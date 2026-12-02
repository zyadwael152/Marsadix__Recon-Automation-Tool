import asyncio
import json

import pytest

from marsadix.core.scope import Scope
from marsadix.models import FindingSource, Severity
from marsadix.asm import nuclei as nuclei_module
from marsadix.web_recon.config import Member2Config
from marsadix.web_recon.errors import TOOL_SKIPPED
from marsadix.asm.nuclei import run_nuclei
from marsadix.web_recon.scope_filter import ScopeEnforcer
from marsadix.web_recon.security import (
    SecurityScanner, detect_waf, missing_security_headers, scan_js_secrets,
)
from marsadix.web_recon.tools import ToolExecution


class _FakeResponse:
    error = ""
    status = 200
    headers = {"server": "cloudflare", "cf-ray": "abc123"}


class _FakeClient:
    async def fetch(self, url, max_bytes=0):
        return None, _FakeResponse()


def _enforcer(*hosts):
    scope = Scope.from_lines(hosts)
    return ScopeEnforcer(scope, hosts[0])


@pytest.fixture
def no_dns(monkeypatch):
    async def _noop(self, normalized):
        return ()
    monkeypatch.setattr(ScopeEnforcer, "ensure_safe_url", _noop)


def test_header_gap_and_waf_fingerprint():
    headers = {"server": "cloudflare", "cf-ray": "abc123"}
    assert detect_waf(headers) == "cloudflare"
    missing = dict(missing_security_headers("https://example.com/", headers))
    assert "hsts" in missing
    assert "csp" in missing
    assert "x-frame-options" in missing
    assert "permissions-policy" in missing


def test_security_scanner_records_header_findings(no_dns):
    cfg = Member2Config(archive_sources=(), tls_check=False)
    scanner = SecurityScanner(_enforcer("example.com"), cfg, _FakeClient())
    batch = asyncio.run(scanner.check_headers(["https://example.com/"], scan_id=9))
    ids = {f.template_id for f in batch.findings}
    assert "waf-detected" in ids
    assert "missing-security-header:hsts" in ids
    assert batch.waf == {"example.com": "cloudflare"}
    assert all(f.scan_id == 9 for f in batch.findings)
    assert all(f.source is FindingSource.SKILL for f in batch.findings)


def test_js_secret_scan_redacts_values():
    secret = "AKIA" + "A" * 16
    findings = scan_js_secrets(
        f"const key = '{secret}'; fetch('/api');", "https://example.com/app.js", 4)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.scan_id == 4
    assert finding.template_id == "js-secret-aws-access-key"
    assert finding.host == "example.com"
    assert secret not in finding.evidence
    evidence = json.loads(finding.evidence)
    assert evidence["redacted"] == "AKIA...AA"


def test_tls_without_https_is_skipped(no_dns):
    cfg = Member2Config(archive_sources=())
    scanner = SecurityScanner(_enforcer("example.com"), cfg, _FakeClient())
    batch = asyncio.run(scanner.check_tls(["http://example.com/"], scan_id=1))
    assert batch.findings == []
    assert batch.outcomes[0].status == TOOL_SKIPPED


def test_tls_findings_cover_expiry_trust_and_protocol():
    cfg = Member2Config(archive_sources=())
    scanner = SecurityScanner(_enforcer("example.com"), cfg, _FakeClient())
    normalized = _enforcer("example.com").check("https://example.com/")
    findings = scanner._tls_findings(3, normalized, {
        "trusted": False, "days_left": -1, "version": "TLSv1",
        "not_after": "Jan  1 00:00:00 2020 GMT"})
    ids = {f.template_id for f in findings}
    assert {"tls-expired", "tls-weak-protocol"} <= ids
    untrusted = scanner._tls_findings(3, normalized, {
        "trusted": False, "days_left": 365, "version": "TLSv1.3"})
    assert {f.template_id for f in untrusted} == {"tls-untrusted"}
    assert all(f.scan_id == 3 for f in findings + untrusted)


def test_nuclei_parses_groups_and_drops_out_of_scope(monkeypatch, no_dns):
    cfg = Member2Config(archive_sources=(), nuclei_tags=("takeover", "exposure"))
    resolver = type("Resolver", (), {"path": lambda self, name: "/bin/nuclei"})()
    payload = "\n".join([
        json.dumps({
            "template-id": "takeover-check",
            "info": {"name": "Takeover", "severity": "high",
                     "tags": ["takeover"], "classification": {"cve-id": []}},
            "matched-at": "https://example.com/",
            "host": "https://example.com/",
        }),
        json.dumps({
            "template-id": "leak",
            "info": {"name": "Leak", "severity": "medium", "tags": ["exposure"]},
            "matched-at": "https://evil.test/leak",
        }),
    ])

    async def fake_run_tool(name, executable, argv, *, input_text=None, timeout=300):
        return ToolExecution(name="nuclei", argv=[executable, *argv],
                             stdout=payload, returncode=0)

    monkeypatch.setattr(nuclei_module, "run_tool", fake_run_tool)
    batch = asyncio.run(run_nuclei(
        ["https://example.com", "https://out.test/"],
        scan_id=11, target="example.com", config=cfg,
        resolver=resolver, enforcer=_enforcer("example.com"),
    ))
    assert len(batch.findings) == 1
    finding = batch.findings[0]
    assert finding.source is FindingSource.NUCLEI
    assert finding.scan_id == 11
    assert finding.severity is Severity.HIGH
    assert finding.owasp_category
    assert batch.groups == {"takeover": 1}
    command = batch.outcome.command
    assert "-tags" in command
    assert command[command.index("-tags") + 1] == "takeover,exposure"
    assert command[command.index("-timeout") + 1] == "10"
    assert "-ni" in command and "-dr" in command


def test_nuclei_stats_and_stderr_survive_and_a_barely_started_queue_is_flagged(monkeypatch, no_dns):
    """nuclei exits 0 with empty stdout when it skips an unresponsive host: the stats line must survive."""
    cfg = Member2Config(archive_sources=(), nuclei_tags=("takeover",))
    resolver = type("Resolver", (), {"path": lambda self, name: "/bin/nuclei"})()
    stats = json.dumps({"requests": "124", "total": "1128", "percent": "10",
                        "errors": "101", "matched": "0", "templates": "1233"})

    async def fake_run_tool(name, executable, argv, *, input_text=None, timeout=300):
        return ToolExecution(name="nuclei", argv=[executable, *argv],
                             stdout="", stderr=stats, returncode=0)

    monkeypatch.setattr(nuclei_module, "run_tool", fake_run_tool)
    batch = asyncio.run(run_nuclei(["https://example.com"], 12, "example.com",
                                   cfg, resolver, _enforcer("example.com")))
    assert batch.findings == []
    details = batch.outcome.details
    assert details["stats"]["requests"] == "124" and details["stats"]["errors"] == "101"
    assert details["run_was_truncated"] is True             # 10% of the queue cannot be a finished run
    assert details["execution_errors"] == 101
    assert "1233" in details["stderr"]                        # the raw stats line is kept, not dropped
    assert "-stats-json" in batch.outcome.command and "-nmhe" in batch.outcome.command


def test_only_an_early_stop_or_a_budget_cut_counts_as_truncated(monkeypatch, no_dns):
    """A finished run with failed requests ends at 99%, not 100%: errors are not a verdict."""
    cfg = Member2Config(archive_sources=(), nuclei_tags=("takeover",))
    resolver = type("Resolver", (), {"path": lambda self, name: "/bin/nuclei"})()

    def batch_for(stats, timed_out=False):
        async def fake_run_tool(name, executable, argv, *, input_text=None, timeout=300):
            return ToolExecution(name="nuclei", argv=[executable, *argv], stdout="",
                                 stderr=json.dumps(stats), returncode=0, timed_out=timed_out)
        monkeypatch.setattr(nuclei_module, "run_tool", fake_run_tool)
        return asyncio.run(run_nuclei(["https://example.com"], 13, "example.com",
                                      cfg, resolver, _enforcer("example.com")))

    healthy = batch_for({"requests": "24", "total": "26", "percent": "92", "errors": "0", "matched": "0"})
    assert healthy.outcome.details["run_was_truncated"] is False
    # scan 48: 5,938/5,968 (99%), 31 requests that could not be executed, finished in
    # 116 s of a 240 s budget. That is a complete run, not a truncated one.
    scan48 = batch_for({"requests": "5938", "total": "5968", "percent": "99", "errors": "31", "matched": "12"})
    assert scan48.outcome.details["run_was_truncated"] is False
    assert scan48.outcome.details["execution_errors"] == 31
    assert scan48.outcome.details["queue_percent"] == 99
    # scan 46: stopped at 66% by -mhe, before -nmhe existed
    scan46 = batch_for({"requests": "11911", "total": "17904", "percent": "66", "errors": "98", "matched": "22"})
    assert scan46.outcome.details["run_was_truncated"] is True
    # the budget itself is the other way to be cut short, whatever the percent says
    killed = batch_for({"requests": "5938", "total": "5968", "percent": "99", "errors": "31"}, timed_out=True)
    assert killed.outcome.details["run_was_truncated"] is True


def test_nuclei_disabled_is_a_skip(no_dns):
    cfg = Member2Config(archive_sources=(), nuclei_enabled=False)
    resolver = type("Resolver", (), {"path": lambda self, name: "/bin/nuclei"})()
    batch = asyncio.run(run_nuclei(
        ["https://example.com"], 1, "example.com",
        cfg, resolver, _enforcer("example.com")))
    assert batch.outcome.status == "skipped"
    assert batch.findings == []


def test_a_bare_ip_or_localhost_target_is_http_not_an_invented_https_origin():
    """Scan #47: the asset host '127.0.0.1' was turned into https://127.0.0.1 beside the
    http://127.0.0.1 httpx had actually found, so half of every template run hit a closed
    port 443 (11,936 = 2 x 5,968 requests, 8,580 errors)."""
    assert nuclei_module._parse_targets(
        ["127.0.0.1"], _enforcer("127.0.0.1"), 10) == ["http://127.0.0.1"]
    assert nuclei_module._parse_targets(
        ["localhost"], _enforcer("localhost"), 10) == ["http://localhost"]
    # a real name is still assumed HTTPS, and an explicit scheme is never rewritten
    assert nuclei_module._parse_targets(
        ["example.com"], _enforcer("example.com"), 10) == ["https://example.com"]
    assert nuclei_module._parse_targets(
        ["http://example.com"], _enforcer("example.com"), 10) == ["http://example.com"]


def test_a_bare_host_next_to_its_observed_url_is_one_target(monkeypatch, no_dns):
    """The asset row and the Web row for the same host must not become two origins."""
    cfg = Member2Config(archive_sources=(), nuclei_tags=("takeover",))
    resolver = type("Resolver", (), {"path": lambda self, name: "/bin/nuclei"})()
    seen = {}

    async def fake_run_tool(name, executable, argv, *, input_text=None, timeout=300):
        seen["targets"] = input_text.splitlines()
        return ToolExecution(name="nuclei", argv=[executable, *argv], stdout="", returncode=0)

    monkeypatch.setattr(nuclei_module, "run_tool", fake_run_tool)
    asyncio.run(run_nuclei(["127.0.0.1", "http://127.0.0.1/", "http://127.0.0.1/admin"],
                           14, "127.0.0.1", cfg, resolver, _enforcer("127.0.0.1")))
    assert seen["targets"] == ["http://127.0.0.1"]


def test_verbose_mode_swaps_silent_for_v_and_counts_why_templates_could_not_run(monkeypatch, no_dns):
    """-v and -silent are a fatal combination in nuclei, and only -v prints the per-template
    reason. That reason is what tells 'a template cannot run here' apart from 'the host is dying'."""
    from marsadix.asm.config import ASMConfig

    resolver = type("Resolver", (), {"path": lambda self, name: "/bin/nuclei"})()
    stderr = "\n".join([
        "[WRN] [cors-misconfig] Could not make http request for http://127.0.0.1/: "
        "unresolved variables found: RDN",
        "[WRN] [ssh-weak-mac-algo] Could not execute request for http://127.0.0.1/: "
        'cause="ssh: handshake failed: invalid packet length"',
        "[WRN] [openbmcs-ssrf] Could not execute request for http://127.0.0.1/: "
        'cause="interactsh client not initialized"',
        "[WRN] [probe] Could not execute request: dial tcp 127.0.0.1:6379: connect: connection refused",
        "[WRN] [something-else] Could not execute request for http://127.0.0.1/",
        json.dumps({"requests": "6032", "total": "6046", "percent": "99", "errors": "22", "matched": "12"}),
    ])

    async def fake_run_tool(name, executable, argv, *, input_text=None, timeout=300):
        return ToolExecution(name="nuclei", argv=[executable, *argv],
                             stdout="", stderr=stderr, returncode=0)

    monkeypatch.setattr(nuclei_module, "run_tool", fake_run_tool)

    quiet = asyncio.run(run_nuclei(["https://example.com"], 15, "example.com",
                                   ASMConfig(), resolver, _enforcer("example.com")))
    assert "-silent" in quiet.outcome.command and "-v" not in quiet.outcome.command
    assert quiet.outcome.details["error_causes"] == {}        # nothing is parsed unless asked

    loud = asyncio.run(run_nuclei(["https://example.com"], 16, "example.com",
                                  ASMConfig(nuclei_verbose=True), resolver, _enforcer("example.com")))
    assert "-v" in loud.outcome.command and "-silent" not in loud.outcome.command
    assert loud.outcome.details["verbose"] is True
    assert loud.outcome.details["error_causes"] == {
        "unresolved_variables": 1, "protocol": 1, "interactsh_disabled": 1,
        "connection": 1, "other": 1,
    }
    # the run is still complete, and the failed requests are a number, not a verdict
    assert loud.outcome.details["run_was_truncated"] is False
    assert loud.outcome.details["execution_errors"] == 22
