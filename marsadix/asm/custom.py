"""
Custom detection skills as a part of the ASM stage (A5, A8): XSS, SQL injection, SSTI, open redirect,
CRLF, Host header, JWT review and .git / .env exposure. The checks themselves live in `skills.py`; this
module chooses WHAT to test and HOW MUCH, and runs them.

Gating (the registry decides, see skills/registry.py):
  active     the low-traffic skills (JWT review, .git/.env exposure, headers, CORS, DNS ...) and,
             only with the explicit --allow-injection opt-in, the injection-style skills
             (XSS, SQLi, SSTI, open redirect, CRLF, Host header)
  passive    nothing (the stage is skipped before this module is reached)

Targets are the live URLs / parameterised URLs the web stage stored. They are re-checked against the scope AND
the network guard here, and `http.ProbeClient` checks both again before every single request.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urlsplit

from .. import db
from ..core import netguard, toolstatus
from ..models import WebItemKind
from ..skills import registry
from . import dnsclient, enum_dns, enum_web, skills as custom_skills
from .dnsclient import DnsClient
from .http import ProbeClient

# which skills run once per host (base URL), once per parameterised URL, or once per domain (DNS)
PARAM_SKILLS = custom_skills.PARAM_SKILLS
HOST_SKILLS = custom_skills.HOST_SKILLS | enum_web.WEB_SKILLS
DNS_SKILLS = enum_dns.DNS_SKILLS

log = logging.getLogger(__name__)

MAX_PARAM_URLS_PER_HOST = 15          # default cap; ASMConfig.probe_max_paths overrides it per scan
MAX_WORKERS = 8

# Measured against a local server with one parameter: sqli 11, ssti 5, xss 1, crlf 1, open-redirect 0.
REQUESTS_PER_INJECTION_POINT = 18

# A path ending in one of these is content, not an endpoint: probing it can only produce noise.
_STATIC_SUFFIXES = (".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
                    ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm",
                    ".pdf", ".zip", ".gz", ".txt", ".xml")

# A GET to one of these can change state on some applications, so it is never probed.
_STATE_CHANGING = ("delete", "remove", "logout", "signout", "reset", "checkout", "transfer",
                   "purchase", "register", "update", "create", "edit", "upload", "payment",
                   "order", "approve", "cancel")


def _is_static_asset(path: str) -> bool:
    return path.lower().endswith(_STATIC_SUFFIXES)


def _is_state_changing(path: str) -> bool:
    low = path.lower()
    return any(word in low for word in _STATE_CHANGING)


def _probe_param_name(path: str) -> str:
    """The parameter name to synthesise for a path that has none.

    `id` for a numeric last segment (a handler that looks an object up), `q` otherwise -
    the name Juice Shop's own search endpoint takes.
    """
    last = path.rstrip("/").rsplit("/", 1)[-1]
    return "id" if last.isdigit() else "q"


def _probe_url(url: str) -> Optional[str]:
    """A discovered path turned into ONE probe URL, or None when it is not worth probing.

    Web discovery only hands over URLs that already carry a query string, so an endpoint
    found without one (Juice Shop's /rest/products/search) was never tested by any
    injection skill: 5,968 nuclei requests and 15 checks, and the one endpoint that would
    have answered was never asked.
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    path = parts.path or "/"
    if path == "/":
        return None                                  # the SPA shell: nothing to inject into
    if parts.query:
        return None                                  # already a parameterised target
    if _is_static_asset(path) or _is_state_changing(path):
        return None
    return url.split("#", 1)[0] + f"?{_probe_param_name(path)}=1"


def _path_cap(max_param_urls: int, request_budget: int, names_per_path: int = 1) -> int:
    """How many injection points one host may have, after the request budget has its say."""
    cap = max(1, int(max_param_urls))
    if request_budget and request_budget > 0:
        affordable = int(request_budget) // (REQUESTS_PER_INJECTION_POINT * max(1, names_per_path))
        cap = max(1, min(cap, affordable))
    return cap


def collect_targets(ctx, *, synthesize: bool = False,
                    max_param_urls: int = MAX_PARAM_URLS_PER_HOST,
                    request_budget: int = 0) -> Tuple[List[custom_skills.Target], List[custom_skills.Target]]:
    """(injection targets, one base target per host), scope- and network-checked and de-duplicated.

    `synthesize` adds one probe URL per discovered path that has no query string (see
    _probe_url). It is only ever true when an injection skill is active, so a scan without
    --allow-injection builds exactly the same list it always did.
    """
    ips = {a["host"]: netguard.asset_ip(a) for a in db.get_assets(ctx.conn, ctx.scan.id)}
    params: List[custom_skills.Target] = []
    hosts: Dict[str, custom_skills.Target] = {}
    per_host: Dict[str, int] = defaultdict(int)
    shapes: Set[tuple] = set()
    cap = _path_cap(max_param_urls, request_budget)

    for w in db.get_web_items(ctx.conn, ctx.scan.id):
        url, host = w["url"], w["host"]
        if not url or not ctx.in_scope(url):
            continue
        ip = ips.get(host)
        if ip and netguard.blocked_reason(ip, ctx.scope):
            continue                              # a name in scope that resolves to an internal address
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            continue
        base = f"{parts.scheme}://{parts.netloc}"
        if w["kind"] == WebItemKind.URL.value and not parts.query:
            hosts.setdefault(base, custom_skills.Target(ctx.scan.id, host, base + "/", base))
        probe = url if parts.query else (_probe_url(url) if synthesize else None)
        if probe is None:
            continue
        if not parts.query and w["kind"] == WebItemKind.JS_FILE.value:
            continue                              # a bundle is evidence for the secret scanner, not a target
        probe_parts = urlsplit(probe)
        names = tuple(sorted(k for k, _ in parse_qsl(probe_parts.query, keep_blank_values=True)))
        shape = (host, probe_parts.path, names)
        if shape not in shapes and per_host[host] < cap:
            shapes.add(shape)
            per_host[host] += 1
            params.append(custom_skills.Target(ctx.scan.id, host, probe, base))
            hosts.setdefault(base, custom_skills.Target(ctx.scan.id, host, base + "/", base))
    if synthesize:
        log.info("injection targets: %d probe URL(s), at most %d per host (one parameter each)",
                 len(params), cap)
    return params, list(hosts.values())


def _run_jobs(client: ProbeClient, dns: DnsClient, jobs, workers: int):
    findings, tested = [], 0

    def work(job):
        name, target = job
        handler = custom_skills.handler_for(name)
        try:
            return handler(dns if name in DNS_SKILLS else client, target) if handler else []
        except Exception:                                    # one broken probe must not stop the others
            log.exception("skill %s failed on %s", name, target.url)
            toolstatus.record(f"skill:{name}", "failed", "exception while probing")
            return []

    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="skill") as pool:
        for res in pool.map(work, jobs):
            tested += 1
            findings.extend(res)
    return findings, tested


def run(ctx, rate_limit: Optional[float] = None, timeout: float = 10,
        max_param_urls: int = MAX_PARAM_URLS_PER_HOST,
        request_budget: int = 0) -> Optional[dict]:
    """Run the active custom skills. None when nothing applies (so callers can leave their result alone)."""
    allow = bool(getattr(ctx.config, "allow_injection", False))
    active = [s for s in registry.active_skills(ctx.mode, allow) if s.engine == "custom"]
    held_back = [s.name for s in registry.active_skills(ctx.mode, True)
                 if s.engine == "custom" and s.needs_opt_in] if not allow else []
    if held_back:
        log.info("injection-style skills not run (they need --allow-injection in active mode): %s", ", ".join(held_back))
    if not active:
        return None

    # Synthesising probe URLs is only worth its requests when an injection skill will use
    # them, so it is tied to the same opt-in. Without --allow-injection this list is exactly
    # what it was before: the URLs that already carry a query string.
    synthesize = allow and any(s.name in PARAM_SKILLS for s in active)
    params, hosts = collect_targets(ctx, synthesize=synthesize,
                                    max_param_urls=max_param_urls,
                                    request_budget=request_budget)
    domain = [custom_skills.Target(ctx.scan.id, ctx.target, "", "")] if ctx.in_scope(ctx.target) else []
    jobs = []
    for s in active:
        if s.name in PARAM_SKILLS:
            jobs += [(s.name, t) for t in params]
        elif s.name in HOST_SKILLS:
            jobs += [(s.name, t) for t in hosts]
        elif s.name in DNS_SKILLS:
            jobs += [(s.name, t) for t in domain]
    if not jobs:
        return None

    rate = rate_limit or getattr(ctx.config, "rate_limit", 10) or 10
    client = ProbeClient(ctx.scope, rate_limit=rate, timeout=timeout)
    dns = DnsClient(ctx.scope, rate_limit=rate, timeout=min(timeout, 5), resolvers=dnsclient.system_resolvers())
    found, tested = _run_jobs(client, dns, jobs, workers=max(1, min(MAX_WORKERS, getattr(ctx.config, "max_concurrent_tools", MAX_WORKERS))))
    saved = db.save_many(ctx.conn, "findings", found) if found else 0
    inventory = db.save_enum_items(ctx.conn, ctx.scan.id, client.inventory + dns.inventory)
    if client.failures:
        tried = max(1, client.requests)
        if client.failures * 2 >= tried:
            log.warning("custom skills: %d of %d request(s) FAILED: the target may be down, "
                        "so %d finding(s) does not mean clean", client.failures, tried, len(found))
            toolstatus.record("custom-skills", "failed", f"{client.failures}/{tried} requests failed")
        else:
            log.info("custom skills: %d of %d request(s) failed", client.failures, tried)
    log.info("custom skills: %d check(s), %d request(s), %d finding(s), %d inventory item(s); finding nothing is NOT proof of safety",
             tested, client.requests + dns.requests, saved, inventory)
    return {"skills": sorted({s.name for s in active}), "checks": tested, "requests": client.requests + dns.requests,
            "failed_requests": client.failures,
            "injection_targets": len(params),
            "synthesised_targets": synthesize,
            "inventory_saved": inventory,
            "findings_detected": sum(f.status.value == "detected" for f in found),
            "findings_need_review": sum(f.status.value == "needs_review" for f in found),
            "findings_saved": saved, "held_back_needs_opt_in": held_back}
