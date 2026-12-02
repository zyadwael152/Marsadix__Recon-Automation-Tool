"""Nuclei wrapper for Member 2 ASM groups A1-A4.

A1 subdomain takeover, A2 exposures/misconfigurations and A3 technology/CVE
templates are one bounded Nuclei invocation with explicit tags, severities,
rate limit, timeout and scope/network-safety checks (A4).

This module deliberately returns `Finding` models instead of writing SQL; the
pipeline persists them through `marsadix.db.save_many`, preserving schema v3.
Nuclei is active reconnaissance and must be called only for active
scans; the caller enforces that gate as well.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Iterable, Optional
from urllib.parse import urlsplit

from marsadix.core.scope import normalize_host
from marsadix.models import (
    Confidence, DetectionStatus, Finding, FindingSource, Severity,
)
from marsadix.owasp import get_owasp_category
from marsadix.skills import get_skill

# Shared, hardened process/config/scope primitives are reused from the web-surface
# package.  The Nuclei engine itself is owned and invoked exclusively by ASM.
from .config import ASMConfig
from .errors import (
    TOOL_FAILED, TOOL_MISSING, TOOL_SKIPPED, ToolOutcome, elapsed_ms, redact,
)
from .scope import ScopeEnforcer
from .runtime import ToolResolver, run_tool
from .cve_verify import verify_cve, apply_verification

logger = logging.getLogger(__name__)

_TAKEOVER_TAGS = {"takeover", "subdomain-takeover", "takeovers"}
_EXPOSURE_TAGS = {"exposure", "exposures", "misconfig", "misconfiguration",
                  "config", "git", "env", "backup", "disclosure"}
_CVE_TAGS = {"cve", "cves", "tech", "technology", "technologies", "cve-match"}

_GROUPS = {
    "takeover": ("nuclei-takeover", "subdomain_takeover"),
    "exposures": ("nuclei-exposures", "git_env_exposure"),
    "tech-cve": ("nuclei-tech-cve", "cve_match"),
}

_SEVERITIES = {
    "critical": Severity.CRITICAL, "high": Severity.HIGH,
    "medium": Severity.MEDIUM, "low": Severity.LOW,
    "info": Severity.INFO, "unknown": Severity.INFO,
}


@dataclass
class NucleiBatch:
    findings: list[Finding] = field(default_factory=list)
    outcome: Optional[ToolOutcome] = None
    groups: dict[str, int] = field(default_factory=dict)


def _tags(info: dict, template_id: str) -> set[str]:
    raw = info.get("tags") if isinstance(info, dict) else None
    if isinstance(raw, str):
        values = raw.replace(";", ",").split(",")
    elif isinstance(raw, (list, tuple, set)):
        values = list(raw)
    else:
        values = []
    values.append(template_id)
    return {str(v).strip().lower() for v in values if str(v).strip()}


def _classify(tags: set[str]) -> tuple[str, str, str]:
    """Return (group key, skill name, finding type)."""
    parts = set()
    for tag in tags:
        parts.update(tag.replace("/", "-").replace("_", "-").split("-"))
    if tags & _TAKEOVER_TAGS or "takeover" in parts:
        return "takeover", *_GROUPS["takeover"]
    if tags & _EXPOSURE_TAGS or parts & {"exposure", "exposures", "misconfig", "git", "env"}:
        return "exposures", *_GROUPS["exposures"]
    return "tech-cve", *_GROUPS["tech-cve"]


def _cve_id(value) -> Optional[str]:
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, (list, tuple, set)):
        values = list(value)
    else:
        return None
    for item in values:
        text = str(item).strip().upper()
        if text.startswith("CVE-"):
            return text
    return None


def _record_to_finding(record: dict, scan_id: int, target: str,
                       enforcer: ScopeEnforcer) -> tuple[Optional[Finding], str]:
    info = record.get("info") if isinstance(record.get("info"), dict) else {}
    template_id = str(record.get("template-id") or record.get("templateID")
                      or record.get("template") or "unknown").strip()
    matched = str(record.get("matched-at") or record.get("matched")
                  or record.get("host") or record.get("url") or "").strip()
    if not matched:
        return None, ""
    if "://" not in matched:
        matched = "https://" + matched
    try:
        normalized = enforcer.check(matched)
    except Exception:
        logger.debug("discarding out-of-scope Nuclei match for %s", template_id)
        return None, ""
    tags = _tags(info, template_id)
    group, skill_name, finding_type = _classify(tags)
    skill = get_skill(skill_name)
    classification = info.get("classification")
    cve = None
    if isinstance(classification, dict):
        cve = _cve_id(classification.get("cve-id") or classification.get("cve_id"))
    if cve is None:
        cve = _cve_id(tags)
    severity = _SEVERITIES.get(str(info.get("severity", "info")).lower(), Severity.INFO)
    title = str(info.get("name") or template_id)
    evidence = {
        "template_id": template_id,
        "matcher": record.get("matcher-name") or record.get("matcher_name"),
        "type": record.get("type"),
        "tags": sorted(tags)[:30],
        "matched_at": normalized.url,
        "ip": record.get("ip"),
        "group": group,
    }
    try:
        port = normalized.port
    except Exception:
        port = None
    finding = Finding(
        scan_id=scan_id,
        host=normalized.host or normalize_host(target) or target,
        source=FindingSource.NUCLEI,
        cve_id=cve,
        title=title,
        template_id=template_id,
        url=normalized.url,
        port=port,
        severity=severity,
        confidence=Confidence.LIKELY,
        evidence=json.dumps(evidence, sort_keys=True, default=str)[:4000],
        verified=False,
        verification_method="nuclei-template",
        status=DetectionStatus.DETECTED,
        owasp_category=get_owasp_category(finding_type),
        source_reference=(skill.source_reference if skill else
                          "ProjectDiscovery nuclei-templates"),
    )
    return finding, group


def _stats_from_stderr(stderr: str) -> Optional[dict]:
    """The last JSON stats line nuclei wrote (it prints one every -si seconds)."""
    for line in reversed((stderr or "").splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict) and "requests" in record:
            return record
    return None


def _execution_errors(stats: Optional[dict]) -> int:
    """How many requests nuclei could not execute. It does not say which unless -v is on."""
    try:
        return int((stats or {}).get("errors") or 0)
    except (TypeError, ValueError):
        return 0


def _queue_percent(stats: Optional[dict]) -> Optional[int]:
    """The share of its own request queue nuclei says it finished, as a number."""
    try:
        return int(str((stats or {}).get("percent") or "").strip().rstrip("%"))
    except (TypeError, ValueError):
        return None


def _run_was_truncated(execution, stats: Optional[dict]) -> bool:
    """Did something end the run before its queue was finished?

    `percent < 100` alone is NOT a truncation signal. nuclei counts only the requests it
    completed, and a request that fails is never completed, so ANY run with one error
    ends below 100%: a complete run against a trivial static server measured
    6,032/6,046 requests (99%) with 22 errors and exit 0. Scan #48 looked the same
    (5,938/5,968, 31 errors) after finishing in 116 s of a 240 s budget and was called
    INCOMPLETE by the old rule.

    What does mean "cut short": the tool was killed by its timeout, or it stopped so far
    into the queue that it cannot have finished. Measured: completed runs sit at 90-99%
    (90% on an 83-template set, 99% on 3,334 templates against a static server), the two
    early stops sat at 10% and 66%, so 80% separates them with room on both sides.
    """
    if bool(getattr(execution, "timed_out", False)):
        return True
    percent = _queue_percent(stats)
    return percent is not None and percent < 80


# Why nuclei could not run a template, from its -v warning lines. Bounded counts, not text.
_ERROR_CAUSES = (
    ("interactsh_disabled", re.compile(r"interactsh client not initialized")),
    ("unresolved_variables", re.compile(r"unresolved variables found")),
    ("protocol", re.compile(r"ssh:|SMB |ReadStatusLine|ftp:|rdp:|mysql:|redis:|mongodb:|dns: ", re.I)),
    ("connection", re.compile(r"connection refused|i/o timeout|context deadline|dial tcp|no route to host", re.I)),
)


def _error_causes(stderr: str) -> dict[str, int]:
    """Group the per-template failure lines from -v stderr into counts she can read."""
    counts: dict[str, int] = {}
    for line in (stderr or "").splitlines():
        if not line.startswith(("[WRN]", "[ERR]")):
            continue
        for name, pattern in _ERROR_CAUSES:
            if pattern.search(line):
                counts[name] = counts.get(name, 0) + 1
                break
        else:
            counts["other"] = counts.get("other", 0) + 1
    return counts


def _inferred_scheme(value: str) -> str:
    """http or https for a target that arrived without a scheme.

    A bare host has no scheme, and the old default (always https) invented a
    port-443 target that nothing listens on: on the IP/localhost scan that dead
    target was half the Nuclei queue and produced 8,580 connection errors.
    httpx already reported the scheme for every host it probed, so those targets
    arrive as full URLs; this only decides the case where nothing was observed.
    An IP literal or a dotless name (localhost) almost always serves plain HTTP;
    a real name is assumed HTTPS.
    """
    host = value.split("/", 1)[0]
    if host.count(":") == 1 and host.rsplit(":", 1)[1].isdigit():
        host = host.rsplit(":", 1)[0]                  # host:port
    host = host.strip("[]").rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
        return "http"
    except ValueError:
        return "https" if "." in host else "http"


def _parse_targets(targets: Iterable[str], enforcer: ScopeEnforcer,
                   limit: int, by_origin: bool = True) -> list[str]:
    selected: dict[str, str] = {}
    for raw in targets:
        if len(selected) >= limit:
            break
        value = str(raw or "").strip()
        if not value:
            continue
        if "://" not in value:
            value = f"{_inferred_scheme(value)}://{value}"
        try:
            normalized = enforcer.check(value)
        except Exception:
            continue
        # Preserve distinct paths: Web discovery is useful to ASM only if
        # endpoint URLs survive the handoff. Nuclei accepts full URLs as
        # targets, and many templates (especially DAST-style checks) need them.
        # The normalized URL is also the stable deduplication key.
        # Nuclei joins BaseURL with template paths that start with "/", so a target
        # that keeps its trailing slash is requested as "//path". Drop the slash;
        # the dedup key keeps the normalized form.
        url = normalized.url
        if not normalized.query and normalized.path.endswith("/"):
            url = url[:-1]
        if by_origin:
            # One target per scheme://host:port. Template runs do not need the
            # discovered paths: every extra path multiplies the WHOLE template
            # queue, which is how 10 URLs on one host became 59,680 requests.
            # DAST-style templates are the exception, and they are opt-in.
            key = normalized.origin
            url = normalized.origin
        else:
            key = normalized.key
        if key in selected:
            continue
        selected[key] = url
    return list(selected.values())


async def run_nuclei(targets: Iterable[str], scan_id: int, target: str,
                     config: ASMConfig, resolver: ToolResolver,
                     enforcer: ScopeEnforcer) -> NucleiBatch:
    """Run one bounded A1-A4 Nuclei pass over in-scope origins."""
    batch = NucleiBatch()
    if not config.nuclei_enabled:
        batch.outcome = ToolOutcome("nuclei", TOOL_SKIPPED, details={"reason": "disabled"})
        return batch
    executable = resolver.path("nuclei")
    if not executable:
        batch.outcome = ToolOutcome("nuclei", TOOL_MISSING,
                                    error="nuclei is not installed or not in PATH")
        return batch

    selected = _parse_targets(targets, enforcer, config.nuclei_max_targets,
                              by_origin=not getattr(config, "nuclei_dast", False))
    if not selected:
        batch.outcome = ToolOutcome("nuclei", TOOL_SKIPPED,
                                    details={"reason": "no in-scope targets"})
        return batch

    safe: list[str] = []
    for origin in selected:
        try:
            normalized = enforcer.check(origin)
            await enforcer.ensure_safe_url(normalized)
            safe.append(origin)
        except Exception as exc:
            logger.debug("nuclei target rejected by scope/DNS safety: %s", type(exc).__name__)
    if not safe:
        batch.outcome = ToolOutcome("nuclei", TOOL_FAILED,
                                    error="all Nuclei targets failed scope/DNS checks")
        return batch

    rate = config.nuclei_rate_limit or config.rate_limit
    request_timeout = max(1, int(config.request_timeout))
    argv = [
        "-jsonl", "-no-color", "-duc", "-ni", "-dr",
        # nuclei exits 0 with empty stdout when it skips a host; these two make it
        # print a JSON progress line on stderr so the outcome can say what happened.
        "-stats-json", "-si", "10",
        # -mhe (default 30 errors per host) makes nuclei drop the rest of a host's
        # templates and exit 0 early: that is why a 600 s budget ended at 32%/66%.
        "-nmhe",
        "-rate-limit", str(max(1, int(rate))),
        "-timeout", str(request_timeout),
        "-retries", str(min(2, max(0, config.retries))),
        "-tags", ",".join(config.nuclei_tags),
    ]
    if config.nuclei_severities:
        argv.extend(["-severity", ",".join(config.nuclei_severities)])
    # Whatever config object calls us (ASMConfig or the Web Recon one), DoS / fuzz / intrusive templates stay off.
    exclude = getattr(config, "nuclei_exclude_tags", ("dos", "fuzz", "intrusive"))
    if exclude:
        argv.extend(["-etags", ",".join(exclude)])
    # Potentially high-impact template engines stay explicitly opt-in.
    if getattr(config, "nuclei_code", False):
        argv.append("-code")
    if getattr(config, "nuclei_file", False):
        argv.append("-file")
    if getattr(config, "nuclei_self_contained", False):
        argv.append("-enable-self-contained")
    if getattr(config, "nuclei_dast", False):
        argv.append("-dast")
    if getattr(config, "nuclei_headless", False):
        argv.append("-headless")
    # -v and -silent are mutually exclusive in nuclei ("both verbose and silent mode
    # specified" is fatal), and only -v prints WHY a template could not run. Findings
    # stay on stdout as JSONL either way, so parsing is unaffected.
    argv.append("-v" if getattr(config, "nuclei_verbose", False) else "-silent")

    start = time.monotonic()
    execution = await run_tool(
        "nuclei", executable, argv, input_text="\n".join(safe),
        timeout=config.nuclei_timeout)
    seen: set[str] = set()
    groups: dict[str, int] = {}
    for line in execution.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict):
            continue
        finding, group = _record_to_finding(record, scan_id, target, enforcer)
        if finding is None:
            continue

        # ── CVE VERIFICATION (Marsadix Patch v1.0) ──────────────────────────
        if getattr(finding, 'cve_id', None):
            try:
                _vr = verify_cve(finding.cve_id, str(finding.url))
                finding = apply_verification(finding, _vr)
                if finding is None:
                    continue   # confirmed false positive
            except Exception as _ve:
                import logging as _lg
                _lg.getLogger(__name__).debug(
                    "CVE verification error for %s: %s",
                    getattr(finding, "cve_id", "?"), _ve
                )
        # ─────────────────────────────────────────────────────────────────────

        key = finding.dedup_key
        if key in seen:
            continue
        seen.add(key)
        batch.findings.append(finding)
        if group:
            groups[group] = groups.get(group, 0) + 1
    batch.groups = groups
    stats = _stats_from_stderr(execution.stderr)
    truncated = _run_was_truncated(execution, stats)
    execution_errors = _execution_errors(stats)
    causes = _error_causes(execution.stderr) if getattr(config, "nuclei_verbose", False) else {}
    if truncated:
        logger.warning(
            "nuclei was stopped by its %ss budget at %s of %s request(s) (%s%%): the run is "
            "INCOMPLETE, so %d finding(s) does not mean clean",
            config.nuclei_timeout, (stats or {}).get("requests"), (stats or {}).get("total"),
            (stats or {}).get("percent"), len(batch.findings),
        )
    elif execution_errors:
        logger.info(
            "nuclei could not execute %s of %s request(s); %s%% of the queue finished. Those are "
            "templates that cannot run against this target, not a run that was cut short.",
            execution_errors, (stats or {}).get("total"), (stats or {}).get("percent"),
        )
    batch.outcome = ToolOutcome(
        "nuclei", execution.status, discovered=len(batch.findings),
        kept=len(batch.findings),
        returncode=execution.returncode, duration_ms=elapsed_ms(start),
        command=["nuclei", *argv], error=execution.error,
        details={"targets": len(safe), "groups": dict(groups),
                 "stderr": redact((execution.stderr or "").strip())[:800],
                 "stats": stats,
                 "run_was_truncated": truncated,
                 "execution_errors": execution_errors,
                 "queue_percent": _queue_percent(stats),
                 "error_causes": causes,
                 "verbose": bool(getattr(config, "nuclei_verbose", False)),
                 "tags": list(config.nuclei_tags),
                 "severities": list(config.nuclei_severities),
                 "rate_limit": rate, "request_timeout": request_timeout,
                 "timeout": config.nuclei_timeout,
                 "engines": {"code": getattr(config, "nuclei_code", False), "file": getattr(config, "nuclei_file", False),
                             "self_contained": getattr(config, "nuclei_self_contained", False),
                             "dast": getattr(config, "nuclei_dast", False), "headless": getattr(config, "nuclei_headless", False)}},
    )
    return batch
