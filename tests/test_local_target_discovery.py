import pytest

from marsadix.recon import stage


@pytest.mark.parametrize("target", ["localhost", "127.0.0.1", "::1", "10.0.0.5"])
def test_ip_and_dotless_targets_skip_external_discovery(target):
    assert stage._is_local_or_ip_target(target)


@pytest.mark.parametrize("target", ["example.com", "0xnull.site", "a.b.example.org"])
def test_domains_still_use_discovery(target):
    assert not stage._is_local_or_ip_target(target)


@pytest.mark.parametrize("target", ["localhost", "127.0.0.1"])
def test_run_never_calls_discover_subdomains_for_local_targets(monkeypatch, target):
    def boom(*a, **k):
        raise AssertionError("discovery must not run for a local/IP target")

    monkeypatch.setattr(stage, "discover_subdomains", boom)

    async def fake_filter(d, domain=None, rate_limit=None):
        return {h: {"sources": s, "ip": "127.0.0.1", "ips": ["127.0.0.1"], "cname": []}
                for h, s in d.items()}

    monkeypatch.setattr(stage, "filter_active_subdomains", fake_filter)
    out = stage.run({"target": target})
    assert list(out["subdomains"]) == [target]
