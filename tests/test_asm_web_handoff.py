"""Integration contract: Web URL inventory is handed to ASM without losing paths."""

from marsadix import db
from marsadix.asm import nuclei as nuclei_module
from marsadix.asm import stage as asm_stage
from marsadix.asm.runtime import ToolExecution
from marsadix.core.config import Config
from marsadix.core.pipeline import Context
from marsadix.core.scope import Scope
from marsadix.models import Asset, Scan, ScanMode, ScanStatus, WebItem, WebItemKind


def test_asm_receives_one_target_per_in_scope_origin(tmp_path, monkeypatch):
    conn = db.connect(":memory:")
    db.init_db(conn)
    scan = Scan(target="example.com", status=ScanStatus.RUNNING,
                mode=ScanMode.ACTIVE, rate_limit=10)
    db.save_scan(conn, scan)
    db.save_many(conn, "assets", [
        Asset(scan_id=scan.id, host="api.example.com", in_scope=True),
        Asset(scan_id=scan.id, host="evil.test", in_scope=False),
    ])
    db.save_many(conn, "web_items", [
        WebItem(scan_id=scan.id, host="api.example.com",
                url="https://api.example.com/", kind=WebItemKind.URL),
        WebItem(scan_id=scan.id, host="api.example.com",
                url="https://api.example.com/admin/login", kind=WebItemKind.ENDPOINT),
        WebItem(scan_id=scan.id, host="api.example.com",
                url="https://api.example.com/assets/app.js", kind=WebItemKind.JS_FILE),
        WebItem(scan_id=scan.id, host="evil.test",
                url="https://evil.test/private", kind=WebItemKind.ENDPOINT),
        WebItem(scan_id=scan.id, host="dev.example.com",
                url="https://dev.example.com/admin", kind=WebItemKind.ENDPOINT),
    ])
    ctx = Context(
        conn=conn, scan=scan,
        scope=Scope.from_lines(["example.com", "*.example.com", "!dev.example.com"]),
        config=Config(db_path=":memory:", output_dir=str(tmp_path / "out"),
                      scan_mode="active", rate_limit=10),
    )

    captured = {}

    async def no_dns(self, normalized):
        return ()

    async def fake_run_tool(name, executable, argv, *, input_text=None, timeout=300):
        captured["targets"] = input_text.splitlines() if input_text else []
        return ToolExecution(name=name, argv=[executable, *argv], stdout="", returncode=0)

    monkeypatch.setattr(asm_stage.ToolResolver, "path", lambda self, name: "/bin/nuclei")
    monkeypatch.setattr(nuclei_module.ScopeEnforcer, "ensure_safe_url", no_dns)
    monkeypatch.setattr(nuclei_module, "run_tool", fake_run_tool)

    result = asm_stage.run(ctx)

    assert result["asm"]["status"] == "ok"
    # One target per origin: every extra path multiplies the whole template queue,
    # which is how 10 URLs on one host became 59,680 requests in scan 45.
    assert captured["targets"] == ["https://api.example.com"]
    assert not any("evil.test" in target or "dev.example.com" in target
                   for target in captured["targets"])
    conn.close()


def test_dast_mode_still_hands_every_discovered_path_to_nuclei(tmp_path, monkeypatch):
    """-dast templates work on URLs, not origins, so that opt-in keeps the paths."""
    conn = db.connect(":memory:")
    db.init_db(conn)
    scan = Scan(target="example.com", status=ScanStatus.RUNNING,
                mode=ScanMode.ACTIVE, rate_limit=10)
    db.save_scan(conn, scan)
    db.save_many(conn, "web_items", [
        WebItem(scan_id=scan.id, host="api.example.com",
                url="https://api.example.com/", kind=WebItemKind.URL),
        WebItem(scan_id=scan.id, host="api.example.com",
                url="https://api.example.com/admin/login", kind=WebItemKind.ENDPOINT),
    ])
    monkeypatch.setenv("MARSADIX_ASM_NUCLEI_DAST", "1")
    ctx = Context(
        conn=conn, scan=scan,
        scope=Scope.from_lines(["example.com", "*.example.com"]),
        config=Config(db_path=":memory:", output_dir=str(tmp_path / "out"),
                      scan_mode="active", rate_limit=10),
    )
    captured = {}

    async def no_dns(self, normalized):
        return ()

    async def fake_run_tool(name, executable, argv, *, input_text=None, timeout=300):
        captured["targets"] = input_text.splitlines() if input_text else []
        return ToolExecution(name=name, argv=[executable, *argv], stdout="", returncode=0)

    monkeypatch.setattr(asm_stage.ToolResolver, "path", lambda self, name: "/bin/nuclei")
    monkeypatch.setattr(nuclei_module.ScopeEnforcer, "ensure_safe_url", no_dns)
    monkeypatch.setattr(nuclei_module, "run_tool", fake_run_tool)

    asm_stage.run(ctx)
    assert captured["targets"] == ["https://api.example.com", "https://api.example.com/admin/login"]
    conn.close()


def test_an_ip_target_gets_one_nuclei_target_not_a_dead_https_twin(tmp_path, monkeypatch):
    """Scan #47: asset host 127.0.0.1 plus Web URL http://127.0.0.1/ produced
    https://127.0.0.1 as a second target. Nothing listens on 443 there, so half the
    template queue was connection errors and the run ended at the timeout."""
    conn = db.connect(":memory:")
    db.init_db(conn)
    scan = Scan(target="127.0.0.1", status=ScanStatus.RUNNING,
                mode=ScanMode.ACTIVE, rate_limit=10)
    db.save_scan(conn, scan)
    db.save_many(conn, "assets", [Asset(scan_id=scan.id, host="127.0.0.1", in_scope=True)])
    db.save_many(conn, "web_items", [
        WebItem(scan_id=scan.id, host="127.0.0.1",
                url="http://127.0.0.1/", kind=WebItemKind.URL),
        WebItem(scan_id=scan.id, host="127.0.0.1",
                url="http://127.0.0.1/rest/products/search?q=1", kind=WebItemKind.ENDPOINT),
    ])
    ctx = Context(
        conn=conn, scan=scan,
        scope=Scope.from_lines(["127.0.0.1"]),
        config=Config(db_path=":memory:", output_dir=str(tmp_path / "out"),
                      scan_mode="active", rate_limit=10),
    )

    captured = {}

    async def no_dns(self, normalized):
        return ()

    async def fake_run_tool(name, executable, argv, *, input_text=None, timeout=300):
        captured["targets"] = input_text.splitlines() if input_text else []
        return ToolExecution(name=name, argv=[executable, *argv], stdout="", returncode=0)

    monkeypatch.setattr(asm_stage.ToolResolver, "path", lambda self, name: "/bin/nuclei")
    monkeypatch.setattr(nuclei_module.ScopeEnforcer, "ensure_safe_url", no_dns)
    monkeypatch.setattr(nuclei_module, "run_tool", fake_run_tool)

    asm_stage.run(ctx)

    assert captured["targets"] == ["http://127.0.0.1"]
    conn.close()


def test_the_stage_log_reports_a_truncated_run_and_not_a_finished_one_with_failures(tmp_path, monkeypatch, caplog):
    """The log line is where she reads the verdict: it must not call a finished run incomplete."""
    import logging

    from marsadix.asm.nuclei import NucleiBatch
    from marsadix.asm.errors import ToolOutcome

    conn = db.connect(":memory:")
    db.init_db(conn)
    scan = Scan(target="example.com", status=ScanStatus.RUNNING,
                mode=ScanMode.ACTIVE, rate_limit=10)
    db.save_scan(conn, scan)
    db.save_many(conn, "assets", [Asset(scan_id=scan.id, host="example.com", in_scope=True)])
    ctx = Context(conn=conn, scan=scan, scope=Scope.from_lines(["example.com"]),
                  config=Config(db_path=":memory:", output_dir=str(tmp_path / "out"),
                                scan_mode="active", rate_limit=10))

    def stage_with(details):
        batch = NucleiBatch()
        batch.outcome = ToolOutcome("nuclei", "ok", details=details)

        async def fake_run_nuclei(**kwargs):
            return batch

        monkeypatch.setattr(asm_stage, "run_nuclei", fake_run_nuclei)
        with caplog.at_level(logging.INFO, logger="marsadix.asm.stage"):
            caplog.clear()
            asm_stage._run_nuclei_stage(ctx)
        return caplog.text

    finished = stage_with({"stats": {"requests": "5938", "total": "5968", "percent": "99",
                                     "errors": "31", "matched": "12"},
                           "run_was_truncated": False, "execution_errors": 31,
                           "queue_percent": 99, "timeout": 240})
    assert "5938/5968 request(s) (99%)" in finished
    assert "31 request(s) could not be executed" in finished
    assert "budget cut the run short" not in finished

    cut = stage_with({"stats": {"requests": "5938", "total": "5968", "percent": "99",
                                "errors": "31", "matched": "12"},
                      "run_was_truncated": True, "execution_errors": 31,
                      "queue_percent": 99, "timeout": 240,
                      "error_causes": {"protocol": 2, "unresolved_variables": 5}})
    assert "the 240s budget cut the run short" in cut
    assert "protocol=2" in cut and "unresolved_variables=5" in cut
    conn.close()
