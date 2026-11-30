import asyncio

from marsadix.recon import stage


def _no_dnsx(monkeypatch):
    async def boom(*a, **k):
        raise AssertionError("dnsx path must not run for a local/IP target")

    monkeypatch.setattr(stage, "filter_active_subdomains", boom)


def test_ip_literal_resolves_to_itself(monkeypatch):
    _no_dnsx(monkeypatch)
    out = stage.run({"target": "127.0.0.1"})
    assert out["subdomains"] == {"127.0.0.1": ["manual"]}


def test_localhost_resolves_locally(monkeypatch):
    _no_dnsx(monkeypatch)
    out = stage.run({"target": "localhost"})
    assert out["subdomains"] == {"localhost": ["manual"]}


def test_resolve_local_shape():
    res = asyncio.run(stage._resolve_local({"127.0.0.1": ["manual"]}))
    assert res["127.0.0.1"]["ip"] == "127.0.0.1"
    assert res["127.0.0.1"]["sources"] == ["manual"]
    assert res["127.0.0.1"]["cname"] == []


def test_domain_target_still_uses_dnsx(monkeypatch):
    called = {}

    async def fake_filter(d, domain=None, rate_limit=None):
        called["yes"] = True
        return {}

    monkeypatch.setattr(stage, "filter_active_subdomains", fake_filter)
    monkeypatch.setattr(stage, "discover_subdomains", lambda *a, **k: {"a.example.com": ["x"]})
    stage.run({"target": "example.com"})
    assert called.get("yes")
