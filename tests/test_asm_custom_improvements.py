from types import SimpleNamespace
from unittest.mock import patch
from marsadix.asm import custom


def test_load_common_wordlist():
    paths = custom._load_common_wordlist(limit=100)
    assert "/api" in paths
    assert "/robots.txt" in paths
    assert all(p.startswith("/") for p in paths)
    assert len(custom._load_common_wordlist(limit=5)) == 5


def test_finding_dedup_key_and_dedupe():
    f1 = SimpleNamespace(
        host="127.0.0.1",
        url="http://127.0.0.1:3000/redirect?to=http://evil.test",
        title="DOM-based XSS via client-side rendering",
        param="dom",
        skill="xss",
    )
    f2 = SimpleNamespace(
        host="127.0.0.1",
        url="http://127.0.0.1:3000/#/search?q=<svg>",
        title="DOM-based XSS via client-side rendering",
        param="dom",
        skill="xss",
    )
    f3 = SimpleNamespace(
        host="127.0.0.1",
        url="http://127.0.0.1:3000/api/Users/12?id=1",
        title="SQL injection",
        param="id",
        skill="sqli",
    )
    f4 = SimpleNamespace(
        host="127.0.0.1",
        url="http://127.0.0.1:3000/api/Users/99?id=2",
        title="SQL injection",
        param="id",
        skill="sqli",
    )

    deduped = custom._dedupe_findings([f1, f2, f3, f4])
    assert len(deduped) == 2
    assert deduped[0] is f1
    assert deduped[1] is f3


def test_discover_js_targets_respects_custom_seed_port():
    ctx = SimpleNamespace(
        conn=None,
        scan=SimpleNamespace(id=1),
        target="127.0.0.1",
        config=SimpleNamespace(seed_port=4567),
        in_scope=lambda u: True,
    )
    with patch("marsadix.asm.custom.db.get_web_items", return_value=[]), \
         patch("marsadix.asm.custom.db.get_services", return_value=[]), \
         patch("marsadix.asm.custom._crawl_spa_playwright", return_value=[]), \
         patch("marsadix.asm.custom._fetch_js_text", return_value=""):
        targets = custom._discover_js_targets(ctx, existing_urls=set(), cap=3)

    assert len(targets) == 3
    assert all(":4567/" in t.url for t in targets)
