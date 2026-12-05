"""
Skills Registry (C5c): ONE central list of every detection skill Marsadix knows.

A skill is a self-contained detection: either a Nuclei template group or a custom
check (SSTI, Open Redirect, CRLF ...), each tied to a documented methodology (A9)
and an OWASP Top 10 category (A7). The registry is what

  * `marsadix skills` prints,
  * the report's Methodology section lists ("which checks were active"),
  * the asm stage (A1-A8) reads to decide what to run.

Two separate facts per skill, and the report shows only what is TRUE of both:

  enabled      the operator wants it (this file's default, or disabled by config)
  implemented  code actually exists for it. A skill is implemented only once its
               handler is registered with @register_handler("<name>"). Listing a
               check that cannot run would make the report claim coverage Marsadix
               does not have, so a skill with no handler is shown as "planned".

How the asm stage author adds a skill:

    from marsadix.skills import register_handler

    @register_handler("ssti")
    def run_ssti(ctx, targets): ...
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional

from ..owasp import OWASP_MAPPING


@dataclass(frozen=True)
class Skill:
    name: str                         # stable id, used in findings' template_id
    title: str
    engine: str                       # "nuclei" | "custom"
    finding_type: str                 # key into owasp.OWASP_MAPPING
    source_reference: str             # documented methodology (A9)
    min_mode: str = "active"          # passive | active: lowest scan mode that may run it
    needs_opt_in: bool = False        # injection-style probes need --allow-injection
    enabled: bool = True
    category: str = "detection"       # "detection" (looks for a weakness) | "enumeration" (maps what is there)

    @property
    def owasp_category(self) -> Optional[str]:
        return OWASP_MAPPING.get(self.finding_type)


SKILLS: List[Skill] = [
    Skill("nosql-sqli", "NoSQL operator injection probe", "custom", "sqli", "Custom JSON operator check", needs_opt_in=True),
    # ---- Nuclei template groups (A1-A3) -------------------------------------------------
    Skill("nuclei-takeover", "Subdomain takeover templates", "nuclei", "subdomain_takeover",
          "ProjectDiscovery nuclei-templates (takeovers)"),
    Skill("nuclei-exposures", "Exposures and misconfigurations", "nuclei", "git_env_exposure",
          "ProjectDiscovery nuclei-templates (exposures, misconfiguration)"),
    Skill("nuclei-tech-cve", "Technology- and CVE-specific templates", "nuclei", "cve_match",
          "ProjectDiscovery nuclei-templates (cves, technologies)"),
    # ---- custom skills on top of Nuclei (A5, A8) ------------------------------------------
    Skill("xss", "Reflected XSS (reflection evidence)", "custom", "xss_detected",
          "OWASP Testing Guide; PortSwigger XSS methodology", needs_opt_in=True, min_mode="active"),
    Skill("sqli", "SQL injection (error / time-based evidence)", "custom", "sqli_detected",
          "OWASP Testing Guide; PortSwigger SQL injection methodology", needs_opt_in=True, min_mode="active"),
    Skill("ssti", "Server-side template injection", "custom", "ssti_detected",
          "PortSwigger SSTI methodology; PayloadsAllTheThings", needs_opt_in=True, min_mode="active"),
    Skill("open-redirect", "Open redirect", "custom", "open_redirect",
          "PortSwigger; PayloadsAllTheThings", needs_opt_in=True, min_mode="active"),
    Skill("crlf", "CRLF injection", "custom", "crlf_injection",
          "PayloadsAllTheThings; HackTricks", needs_opt_in=True, min_mode="active"),
    Skill("host-header", "Host header injection", "custom", "host_header_injection",
          "PortSwigger Host header attacks; HackTricks", needs_opt_in=True, min_mode="active"),
    Skill("jwt", "JWT weaknesses", "custom", "jwt_weakness",
          "PortSwigger JWT attacks; HackTricks"),
    Skill("git-env-exposure", "Exposed .git / .env files", "custom", "git_env_exposure",
          "OWASP Testing Guide; HackTricks"),
    Skill("graphql-introspection", "GraphQL introspection enabled", "custom", "git_env_exposure",
          "PortSwigger GraphQL API vulnerabilities; HackTricks"),
    Skill("js-secrets", "Hardcoded secrets and source maps in JS bundles", "custom", "git_env_exposure",
          "OWASP Testing Guide (WSTG-INFO-05); SecretFinder"),
    # ---- enumeration skills: findings (info / low / medium) AND an inventory of what was seen ---------------
    Skill("security-headers", "Security headers and version-revealing headers", "custom", "missing_security_headers",
          "OWASP Secure Headers Project; OWASP Testing Guide (WSTG-CONF-07)", category="enumeration"),
    Skill("cors", "CORS policy (reflected / null origin, credentials)", "custom", "cors_misconfiguration",
          "PortSwigger CORS; OWASP Testing Guide (WSTG-CLNT-07)", category="enumeration"),
    Skill("robots-sitemap", "robots.txt and sitemap.xml inventory", "custom", "robots_disclosure",
          "OWASP Testing Guide (WSTG-INFO-03)", category="enumeration"),
    Skill("directory-listing", "Directory listing enabled", "custom", "directory_listing",
          "OWASP Testing Guide (WSTG-CONF-04)", category="enumeration"),
    Skill("dns-zone-transfer", "DNS zone transfer (AXFR) allowed", "custom", "zone_transfer",
          "RFC 5936; OWASP Testing Guide (WSTG-INFO-02)", category="enumeration"),
    Skill("email-security", "SPF, DMARC, MTA-STS and DKIM posture", "custom", "email_security",
          "RFC 7208 (SPF); RFC 7489 (DMARC); RFC 8461 (MTA-STS)", category="enumeration"),
    Skill("dns-wildcard", "Wildcard DNS record", "custom", "dns_wildcard",
          "RFC 4592; OWASP Testing Guide (WSTG-INFO-04)", category="enumeration"),
]

_HANDLERS: Dict[str, Callable] = {}


_LOADED = False


def _load_handlers() -> None:
    """Import the modules that register handlers (asm/*). Done lazily, once, so that
    `marsadix skills` and the report see the real implementation state."""
    global _LOADED
    if _LOADED:
        return
    _LOADED = True
    for mod in ("marsadix.asm.stage", "marsadix.asm.skills"):
        try:
            __import__(mod)
        except ImportError:
            pass


def register_handler(name: str):
    """Decorator: mark skill `name` as implemented by the decorated function."""
    if name not in {s.name for s in SKILLS}:
        raise KeyError(f"unknown skill {name!r}: add it to SKILLS first")

    def deco(fn: Callable) -> Callable:
        _HANDLERS[name] = fn
        return fn
    return deco


def is_implemented(name: str) -> bool:
    _load_handlers()
    return name in _HANDLERS


def get_skill(name: str) -> Optional[Skill]:
    return next((s for s in SKILLS if s.name == name), None)


def all_skills() -> List[Skill]:
    return list(SKILLS)


_MODE_ORDER = {"passive": 0, "active": 1}


def _norm(mode: str) -> str:
    """Old mode names (standard / full) mean active."""
    m = str(mode).strip().lower()
    return "active" if m in ("standard", "full") else m


def active_skills(mode: str = "active", allow_injection: bool = True,
                  disabled: Iterable[str] = ()) -> List[Skill]:
    """Skills that are enabled, implemented and allowed in this scan mode / opt-in state."""
    rank = _MODE_ORDER.get(_norm(mode), 0)
    off = set(disabled)
    return [s for s in SKILLS
            if s.enabled and s.name not in off and is_implemented(s.name)
            and rank >= _MODE_ORDER[_norm(s.min_mode)]
            and (allow_injection or not s.needs_opt_in)]


def render_table(mode: str = "active") -> str:
    """Plain-text table for `marsadix skills`."""
    act = {s.name for s in active_skills(mode, allow_injection=True)}
    rows = [("skill", "kind", "OWASP", "state", "source")]
    for s in SKILLS:
        state = ("active" if s.name in act else
                 "planned (no handler yet)" if not is_implemented(s.name) else "off")
        rows.append((s.name, s.category, (s.owasp_category or "-").split("-")[0], state, s.source_reference))
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip() for r in rows)
