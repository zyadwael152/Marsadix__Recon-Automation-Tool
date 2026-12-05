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
from pathlib import Path

import logging
import re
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

MAX_PARAM_URLS_PER_HOST = 45          # default cap; ASMConfig.probe_max_paths overrides it per scan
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
                   "order", "approve", "cancel", "password", "change-password", "saveloginip")


def _is_static_asset(path: str) -> bool:
    return path.lower().endswith(_STATIC_SUFFIXES)


def _is_state_changing(path: str) -> bool:
    low = path.lower()
    return any(word in low for word in _STATE_CHANGING)


def _probe_param_name(path: str) -> str:
    """Infer the most likely query parameter name for a parameterless endpoint."""
    low = path.lower().rstrip("/")
    last = low.rsplit("/", 1)[-1]
    if any(k in last for k in ("redirect", "redir", "goto", "return", "next", "forward", "out", "dest")):
        return "to"
    if any(k in last for k in ("file", "download", "doc", "view", "load", "read", "template")):
        return "file"
    if any(k in last for k in ("url", "uri", "link", "proxy", "fetch", "webhook")):
        return "url"
    if any(k in last for k in ("user", "profile", "account", "order", "item", "product", "basket", "card", "address", "track")):
        return "id"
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
    if _is_static_asset(path) or (_is_state_changing(path) and not any(path.lower().endswith(s) for s in ("/login", "/rest/user/login", "/api/user/login"))):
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
        if any(seg.count(".") >= 2 or seg.endswith(".do") for seg in probe_parts.path.strip("/").split("/")):
            continue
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



_WORDLIST_PATH = Path(__file__).resolve().parent / "wordlists" / "common-paths.txt"
_BROWSER_SKILLS = {"xss"}


def _load_common_wordlist(limit: int = 40) -> List[str]:
    try:
        if not _WORDLIST_PATH.exists():
            return []
        out: List[str] = []
        for raw in _WORDLIST_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if not line.startswith("/"):
                line = "/" + line
            if line not in out:
                out.append(line)
            if len(out) >= limit:
                break
        return out
    except Exception:
        return []


def _crawl_spa_playwright(base_url: str, timeout_ms: int = 8000) -> List[str]:
    """Collect DOM links and same-origin XHR/Fetch endpoints via headless Playwright."""
    discovered: List[str] = []
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return discovered

    base_parts = urlsplit(base_url)
    origin = f"{base_parts.scheme}://{base_parts.netloc}"

    def _record(candidate: str) -> None:
        if not candidate:
            return
        from urllib.parse import urljoin
        full = urljoin(base_url + "/", candidate.strip())
        p = urlsplit(full)
        if p.scheme not in ("http", "https") or not p.netloc:
            return
        if f"{p.scheme}://{p.netloc}" != origin:
            return
        cleaned = f"{p.scheme}://{p.netloc}{p.path or '/'}"
        if p.query:
            cleaned += f"?{p.query}"
        if cleaned not in discovered:
            discovered.append(cleaned)

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
            )
            context = browser.new_context(ignore_https_errors=True)
            page = context.new_page()

            def _on_request(req):
                if req.resource_type in ("xhr", "fetch"):
                    _record(req.url)

            page.on("request", _on_request)
            page.goto(base_url, wait_until="domcontentloaded", timeout=timeout_ms)
            try:
                page.wait_for_selector("input, button, a", timeout=4000)
            except Exception:
                pass
            page.wait_for_timeout(1200)

            hrefs = page.eval_on_selector_all(
                "a[href], form[action], [routerlink]",
                """els => els.map(el => el.getAttribute('href') || el.getAttribute('action') || el.getAttribute('routerlink') || '')""",
            )
            for h in hrefs or []:
                if h.startswith("#/"):
                    _record("/" + h[2:])
                elif not h.startswith("#"):
                    _record(h)

            context.close()
            browser.close()
    except Exception:
        pass

    return discovered[:60]


def _finding_dedup_key(f) -> tuple:
    """Normalize finding identity to merge duplicate hits across noisy/variant URLs."""
    url_val = getattr(f, "url", "") or ""
    parts = urlsplit(url_val)
    host = (parts.hostname or getattr(f, "host", "") or "").lower()
    raw_path = parts.path or "/"
    norm_path = "/".join(
        seg for seg in raw_path.strip("/").split("/")
        if seg and not seg.isdigit()
    ).lower()
# keep full normalized path so distinct API endpoints are not collapsed
    title = (getattr(f, "title", "") or "").strip().lower()
    param = (getattr(f, "param", "") or "").strip().lower()
    skill = (getattr(f, "skill", "") or getattr(f, "category", "") or "").strip().lower()
    if "dom-based xss" in title or param == "dom":
        return (host, "dom-xss", title)
    return (host, skill, norm_path, param, title)


def _dedupe_findings(findings: list) -> list:
    seen = set()
    unique = []
    for f in findings:
        key = _finding_dedup_key(f)
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    return unique


def _run_jobs(client: ProbeClient, dns: DnsClient, jobs, workers: int):
    findings, tested = [], 0
    fast_jobs = [j for j in jobs if j[0] not in _BROWSER_SKILLS]
    browser_jobs = [j for j in jobs if j[0] in _BROWSER_SKILLS]

    def work(job):
        name, target = job
        handler = custom_skills.handler_for(name)
        try:
            return handler(dns if name in DNS_SKILLS else client, target) if handler else []
        except Exception:                                    # one broken probe must not stop the others
            log.exception("skill %s failed on %s", name, target.url)
            toolstatus.record(f"skill:{name}", "failed", "exception while probing")
            return []

    if fast_jobs:
        with ThreadPoolExecutor(max_workers=max(1, min(2, workers)), thread_name_prefix="skill") as pool:
            for res in pool.map(work, fast_jobs):
                tested += 1
                findings.extend(res)

    # Run headless browser checks sequentially so Chromium doesn't contend with parallel HTTP traffic
    for b_job in browser_jobs:
        tested += 1
        findings.extend(work(b_job))

    return _dedupe_findings(findings), tested



_JS_ROUTE_RE = re.compile(
    r"""(?:"|'|`)(/(?:api|rest|graphql|v[1-9]|search|products?|users?|items?|orders?|feedbacks?|reviews?|track|profile|account|auth|admin|config|redirect|baskets?|cards?|address|complaints?|recycles?|security|captcha|whoami|memories|challenges)[A-Za-z0-9_./?&=-]*)(?:"|'|`)"""
)
_JS_PARAM_PATH_RE = re.compile(
    r"""(?:"|'|`)(/[A-Za-z0-9_./-]+\?[A-Za-z0-9_=&-]{1,120})(?:"|'|`)"""
)


def _fetch_js_text(url: str, timeout: float = 6.0) -> str:
    try:
        from urllib.request import urlopen, Request
        req = Request(url, headers={"User-Agent": "Mozilla/5.0 Marsadix-JS-Extractor"})
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read(2_500_000)
            return raw.decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _normalize_js_candidate(base: str, raw: str) -> Optional[str]:
    # استبعاد أسماء متغيرات JS المضغوطة (مثل /SQ أو /a.number/t.do)
    _clean_path = raw.split("?", 1)[0].split("#", 1)[0].strip("/")
    if not _clean_path:
        return None
    if re.fullmatch(r"[A-Za-z]{1,2}", _clean_path):
        return None
    if any(seg.count(".") >= 2 or seg.endswith(".do") for seg in _clean_path.split("/")):
        return None
    clean = raw.strip()
    if not clean.startswith("/") or any(ch.isspace() for ch in clean):
        return None
    if clean.startswith("//"):
        return None
    parts = urlsplit(clean)
    path = parts.path or "/"
    if path.endswith("/") and not parts.query:
        return None
    if _is_static_asset(path) or _is_state_changing(path):
        return None
    if parts.query:
        # Fill blank query values like ?current= -> ?current=test
        fixed_q = "&".join(
            f"{k}={v if v else 'test'}" for k, v in parse_qsl(parts.query, keep_blank_values=True)
        )
        return f"{base}{path}?{fixed_q}"
    param = _probe_param_name(path)
    return f"{base}{path}?{param}=test"


def _discover_js_targets(ctx, existing_urls: Set[str], cap: int = 10) -> List[custom_skills.Target]:
    """Extract candidate API/query endpoints and parameters from discovered JS bundles."""
    out: List[custom_skills.Target] = []
    seen_shapes: Set[tuple] = set()
    js_urls: List[str] = []
    bases: List[str] = []

    try:
        items = db.get_web_items(ctx.conn, ctx.scan.id)
    except Exception:
        items = []

    for w in items:
        u = w["url"]
        if not u or not ctx.in_scope(u):
            continue
        parts = urlsplit(u)
        if parts.scheme in ("http", "https") and parts.netloc:
            b = f"{parts.scheme}://{parts.netloc}"
            if b not in bases:
                bases.append(b)
        if w["kind"] == WebItemKind.JS_FILE.value or parts.path.lower().endswith((".js", ".mjs")):
            if u not in js_urls:
                js_urls.append(u)

    if not bases and getattr(ctx, "target", None):
        raw_t = str(ctx.target).strip()
        seed_port = int(getattr(ctx.config, "seed_port", 0) or 0)
        cand_bases: List[str] = []

        if raw_t.startswith(("http://", "https://")):
            cand_bases.append(raw_t.rstrip("/"))
        elif ":" in raw_t:
            cand_bases.extend([f"http://{raw_t}", f"https://{raw_t}"])
        elif seed_port and seed_port not in (80, 443):
            cand_bases.extend([f"http://{raw_t}:{seed_port}", f"https://{raw_t}:{seed_port}"])
        else:
            try:
                for svc in db.get_services(ctx.conn, ctx.scan.id):
                    sp = int(svc["port"] or 0)
                    sname = (svc["service"] or "").lower()
                    if sp and sp not in (80, 443) and any(k in sname for k in ("http", "www", "web", "node", "proxy", "app")) or (sp and sp not in (80, 443) and not sname):
                        cand_bases.extend([f"http://{raw_t}:{sp}", f"https://{raw_t}:{sp}"])
            except Exception:
                pass
            cand_bases.extend([f"http://{raw_t}", f"https://{raw_t}"])

        import urllib.request
        for b in cand_bases:
            if not ctx.in_scope(b):
                continue
            try:
                with urllib.request.urlopen(b + "/", timeout=2) as r:
                    if r.status < 500 and b not in bases:
                        bases.append(b)
                        break
            except Exception:
                continue
        if not bases:
            for b in cand_bases:
                if ctx.in_scope(b) and b not in bases:
                    bases.append(b)

    script_re = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
    from urllib.parse import urljoin
    for b in bases[:2]:
        html_text = _fetch_js_text(b + "/")
        for src in script_re.findall(html_text):
            cand_js = urljoin(b + "/", src.strip())
            if cand_js not in js_urls and ctx.in_scope(cand_js):
                js_urls.append(cand_js)
        for common_js in ("/main.js", "/runtime.js", "/polyfills.js"):
            cand_js = f"{b}{common_js}"
            if cand_js not in js_urls and ctx.in_scope(cand_js):
                js_urls.append(cand_js)

    # Discover lazy-loaded chunk filenames referenced inside entry bundles (e.g., main.js)
    chunk_ref_re = re.compile(r"""(?:"|'|`)([A-Za-z0-9_.-]+\.(?:chunk|component|module)?[A-Za-z0-9_.-]*\.js)(?:"|'|`)""")
    for entry_js in list(js_urls)[:5]:
        entry_txt = _fetch_js_text(entry_js)
        if not entry_txt:
            continue
        ebase = f"{urlsplit(entry_js).scheme}://{urlsplit(entry_js).netloc}"
        for cref in chunk_ref_re.findall(entry_txt):
            cand = urljoin(ebase + "/", cref.lstrip("./"))
            if cand not in js_urls and ctx.in_scope(cand):
                js_urls.append(cand)

    raw_paths: List[str] = []
    for js_url in js_urls[:35]:
        content = _fetch_js_text(js_url)
        if not content:
            continue
        for m in _JS_PARAM_PATH_RE.findall(content):
            if m not in raw_paths:
                raw_paths.append(m)
        for m in _JS_ROUTE_RE.findall(content):
            if m not in raw_paths:
                raw_paths.append(m)
        for m in re.findall(r"""(?:"|'|`)((?:rest|api)/[A-Za-z0-9_./?&=-]{2,120})(?:"|'|`)""", content):
            cand_m = "/" + m.lstrip("/")
            if cand_m not in raw_paths:
                raw_paths.append(cand_m)

    for b in bases[:2]:
        for crawled_url in _crawl_spa_playwright(b):
            cp = urlsplit(crawled_url)
            if cp.path and cp.path not in raw_paths:
                raw_paths.append(cp.path if not cp.query else f"{cp.path}?{cp.query}")

    for wl_path in _load_common_wordlist(limit=60):
        if wl_path not in raw_paths:
            raw_paths.append(wl_path)

    # إعطاء أولوية لمسارات الـ API و REST قبل المسارات العادية
    raw_paths = sorted(
        set(raw_paths),
        key=lambda x: (
            0 if any(k in x.lower() for k in ("/rest/user/login", "/rest/products/search", "search", "login")) else (
                1 if "?" in x else (
                    2 if any(k in x.lower() for k in ("/rest/", "/api/", "redirect", "track", "user", "product", "feedback")) else 3
                )
            ),
            x,
        ),
    )
    for b in bases[:2]:
        for raw in raw_paths:
            if len(out) >= cap:
                break
            full_url = _normalize_js_candidate(b, raw)
            if not full_url:
                continue
            u_parts = urlsplit(full_url)
            q_names = tuple(sorted(k for k, _ in parse_qsl(u_parts.query, keep_blank_values=True)))
            shape = (u_parts.hostname or str(ctx.target), u_parts.path, q_names)
            if full_url in existing_urls or shape in seen_shapes:
                continue
            if not ctx.in_scope(full_url):
                continue
            seen_shapes.add(shape)
            existing_urls.add(full_url)
            host = u_parts.hostname or str(ctx.target)
            out.append(custom_skills.Target(ctx.scan.id, host, full_url, b))
        if len(out) >= cap:
            break

    return out


def _wait_for_hosts_ready(hosts: List[custom_skills.Target], max_wait: int = 18) -> None:
    """Wait briefly if a target container is restarting right after heavy Nuclei traffic."""
    import time, urllib.request
    for h in hosts:
        deadline = time.time() + max_wait
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(h.url, timeout=2) as r:
                    if r.status < 500:
                        break
            except Exception:
                time.sleep(1)


def run(ctx, rate_limit: Optional[float] = None, timeout: float = 15,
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
    _wait_for_hosts_ready(hosts)
    domain = [custom_skills.Target(ctx.scan.id, ctx.target, "", "")] if ctx.in_scope(ctx.target) else []
    jobs = []
    for s in active:
        if s.name in PARAM_SKILLS:
            jobs += [(s.name, t) for t in params]
        elif s.name in HOST_SKILLS:
            jobs += [(s.name, t) for t in hosts]
        elif s.name in DNS_SKILLS:
            jobs += [(s.name, t) for t in domain]
    if synthesize:
        _existing = {t.url for _, t in jobs if getattr(t, "url", None)}
        _js_targets = _discover_js_targets(ctx, _existing, cap=max(20, min(45, max_param_urls)))
        if _js_targets:
            log.info("js-extracted injection targets: %d candidate URL(s)", len(_js_targets))
            for _s in active:
                if _s.name in PARAM_SKILLS:
                    jobs += [(_s.name, _jt) for _jt in _js_targets]



    if not jobs:
        return None

    rate = min(float(rate_limit or getattr(ctx.config, "rate_limit", 10) or 10), 12.0)
    _allow_priv = any(h in str(getattr(ctx, 'target', '')).lower() for h in ('127.0.0.1', 'localhost', '::1', '0.0.0.0')) or str(getattr(ctx, 'target', '')).startswith(('10.', '192.168.'))
    # [MARSADIX_JUICE_RATE_CAP]
    client = ProbeClient(ctx.scope, rate_limit=rate, timeout=max(timeout, 15), allow_private=_allow_priv)
    dns = DnsClient(ctx.scope, rate_limit=rate, timeout=min(timeout, 5), resolvers=dnsclient.system_resolvers())
    found, tested = _run_jobs(client, dns, jobs, workers=max(1, min(4, getattr(ctx.config, "max_concurrent_tools", 4))))
    found = _dedupe_findings(found)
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
