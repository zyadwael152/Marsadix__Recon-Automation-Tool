"""ASM stage: run active Nuclei checks against in-scope Web/asset inventory.

Web owns discovery and enrichment. ASM owns vulnerability-template execution
and persistence. This stage intentionally consumes the shared DB inventory
instead of importing or invoking the Web Recon pipeline.
"""
from __future__ import annotations

import asyncio
import logging
from urllib.parse import urlsplit

from marsadix import db
from marsadix.skills import register_handler
from .config import ASMConfig
from .scope import ScopeEnforcer
from .runtime import ToolResolver

from .custom import run as run_custom
from .nuclei import run_nuclei

log = logging.getLogger(__name__)


def _targets(ctx) -> list[str]:
    """Build a stable candidate list from this scan's assets and Web inventory."""
    web = [str(row["url"]) for row in db.get_web_items(ctx.conn, ctx.scan.id) if row["url"]]
    # httpx reported the scheme it actually answered on for every host it probed,
    # and that URL is in `web`. A bare asset host carries no scheme, so adding it
    # next to an observed URL invents a second origin (https://host:443 beside
    # http://host:80) that nothing listens on: in scan #47 that dead target was
    # 5,968 of 11,936 requests and 8,580 of 8,580 errors.
    observed = {_host_of(url) for url in web}
    values: list[str] = []
    for row in db.get_assets(ctx.conn, ctx.scan.id):
        host = str(row["host"] or "")
        if host and _host_of(host) not in observed:
            values.append(host)
    values.extend(web)
    # Preserve order while removing exact duplicates; the Nuclei wrapper
    # further canonicalizes to one in-scope request per origin.
    return list(dict.fromkeys(values))


def _host_of(value: str) -> str:
    """The host part of a URL, or the value itself when it is already a host."""
    parts = urlsplit(value if "://" in value else f"//{value}")
    return (parts.hostname or "").lower()


def _run_nuclei_stage(ctx) -> dict:
    """Execute ASM Nuclei checks for active scans only."""
    if not ctx.allows("active"):
        return {"skipped": "ASM checks send traffic to the target: they need --mode active"}

    # ASM owns its Nuclei configuration; shared runtime limits are inherited
    # from the main application config, never from Web Recon.
    cfg = ASMConfig.from_runtime(ctx.config)
    if not cfg.nuclei_enabled:
        return {"asm": {"engine": "nuclei", "status": "skipped",
                        "reason": "disabled by MARSADIX_ASM_NUCLEI_ENABLED"}}

    targets = _targets(ctx)
    if not targets:
        return {"skipped": "ASM found no asset or Web URL candidates"}

    enforcer = ScopeEnforcer(
        scope=ctx.scope,
        target=ctx.target,
        allow_private=cfg.allow_private,
        dns_timeout=cfg.dns_timeout,
    )
    resolver = ToolResolver(cfg)
    batch = asyncio.run(run_nuclei(
        targets=targets,
        scan_id=ctx.scan.id,
        target=ctx.target,
        config=cfg,
        resolver=resolver,
        enforcer=enforcer,
    ))

    saved = db.save_many(ctx.conn, "findings", batch.findings) if batch.findings else 0
    outcome = batch.outcome.to_dict() if batch.outcome else None
    log.info(
        "ASM Nuclei completed for scan #%s: status=%s findings=%s saved=%s",
        ctx.scan.id,
        (batch.outcome.status if batch.outcome else "unknown"),
        len(batch.findings), saved,
    )
    details = (outcome or {}).get("details") or {}
    stats = details.get("stats") or {}
    # Only a budget cut is a truncated run: nuclei counts a failed request as unfinished,
    # so every run with one error ends below 100% and that says nothing about coverage.
    suffix = ""
    if details.get("run_was_truncated"):
        suffix = ("; the %ss budget cut the run short, so 0 findings does not mean clean"
                  % details.get("timeout"))
    if stats:                                            # "ok, 0 findings" must not hide a skipped host
        log.info(
            "ASM Nuclei run detail: %s/%s request(s) (%s%%), %s request(s) could not be "
            "executed, %s match(es)%s",
            stats.get("requests"), stats.get("total"), stats.get("percent"),
            details.get("execution_errors", stats.get("errors")), stats.get("matched"), suffix,
        )
    causes = details.get("error_causes") or {}
    if causes:                                           # only in MARSADIX_ASM_NUCLEI_VERBOSE=1 mode
        log.info("ASM Nuclei templates that could not run: %s",
                 ", ".join(f"{name}={count}" for name, count in sorted(causes.items())))
    return {
        "asm": {
            "engine": "nuclei",
            "status": batch.outcome.status if batch.outcome else "unknown",
            "targets_considered": len(targets),
            "findings_detected": len(batch.findings),
            "findings_saved": saved,
            "groups": dict(batch.groups),
            "outcome": outcome,
        }
    }


def run(ctx) -> dict:
    """The ASM stage: Nuclei template checks, then the custom detection skills (skills/registry.py decides which)."""
    out = _run_nuclei_stage(ctx)
    if not ctx.allows("active"):
        return out                                   # passive: nothing may touch the target
    import time, urllib.request
    time.sleep(2)
    for _u in _targets(ctx)[:2]:
        if _u.startswith(("http://", "https://")):
            _deadline = time.time() + 20
            while time.time() < _deadline:
                try:
                    _t0 = time.monotonic()
                    with urllib.request.urlopen(_u, timeout=3) as _r:
                        _ = _r.read(64)
                    if (time.monotonic() - _t0) < 0.6:
                        break
                except Exception:
                    pass
                time.sleep(1)
    cfg = ASMConfig.from_runtime(ctx.config)
    custom = run_custom(ctx, rate_limit=cfg.rate_limit, timeout=cfg.request_timeout,
                        max_param_urls=cfg.probe_max_paths,
                        request_budget=cfg.probe_request_budget)
    if custom is None:
        return out
    if out.get("skipped"):                           # Nuclei had nothing to do, but the custom skills did
        out = {"asm": {"engine": "nuclei", "status": "skipped", "reason": out["skipped"]}}
    out["custom_skills"] = custom
    return out


# The registry lists a skill as "active" only when code for it exists: this stage runs the three Nuclei groups.
for _name in ("nuclei-takeover", "nuclei-exposures", "nuclei-tech-cve"):
    register_handler(_name)(run)
