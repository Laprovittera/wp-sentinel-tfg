"""YAML rule engine tests (unit-level, no live network)."""

import threading

from wpsentinel.engines import yaml_rules as eng
from wpsentinel.engines.yaml_rules import YamlRulesEngine
from wpsentinel.net import HttpResult
from wpsentinel.target import Target
from wpsentinel.engines.base import ScanContext


def _ctx():
    t = Target(raw="https://example.com/").normalize()
    return ScanContext(scan_id="t", target=t, profile="normal", scan_config={},
                       cancel_event=threading.Event(), db=None, engine_outputs={})


def _resp(body, status=200):
    return HttpResult(ok=status < 400, status_code=status, headers={},
                      body=body, final_url="https://example.com/")


def test_loads_default_rules():
    rules = YamlRulesEngine().load_rules()
    assert len(rules) >= 20
    ids = {r["id"] for r in rules}
    assert "R-CONF-001" in ids and "R-GIT-001" in ids
    assert "R-XMLRPC-001" in ids and "R-API-001" in ids
    # every rule must define the fields the engine consumes
    for r in rules:
        assert r.get("id") and r.get("title") and r.get("paths")
        assert r.get("severity") in ("critical", "high", "medium", "low", "info")
        assert r.get("category")


def test_should_run_always():
    ok, _ = YamlRulesEngine().should_run(_ctx())
    assert ok is True
    assert YamlRulesEngine().is_installed() is True


def test_match_status_only():
    m, _ = YamlRulesEngine._match(_resp("anything"), [200], [], [])
    assert m is True
    m, _ = YamlRulesEngine._match(_resp("anything", status=404), [200], [], [])
    assert m is False


def test_match_body_contains_and_exclusions():
    m, _ = YamlRulesEngine._match(_resp("define('DB_PASSWORD', 'x')"),
                                  [200], ["DB_PASSWORD"], [])
    assert m is True
    m, _ = YamlRulesEngine._match(_resp("hello"), [200], ["DB_PASSWORD"], [])
    assert m is False
    m, _ = YamlRulesEngine._match(_resp("page 404", status=200), [200],
                                  ["DB_PASSWORD"], [])
    assert m is False


def test_run_checks_produces_findings(monkeypatch):
    calls = {}

    def fake_request(url, **k):
        calls[url] = k.get("method", "GET")
        if "wp-config.php" in url:
            return _resp("define('DB_PASSWORD', 'secret');")
        if ".env" in url:
            return _resp("APP_KEY=abc DB_PASSWORD=xyz")
        if ".git" in url:
            return _resp("[core]\n\trepositoryformatversion = 0")
        if "debug.log" in url or "error_log" in url:
            return _resp("PHP Fatal error: stack trace ...")
        return _resp("not found", status=404)
    monkeypatch.setattr(eng, "request", fake_request)

    r = YamlRulesEngine().run_checks(_ctx())
    assert r.stats["rules_loaded"] >= 6
    assert r.stats["matches"] >= 4
    titles = {f.title.split("]")[0].strip("[") for f in r.findings}
    assert "R-CONF-001" in titles
    assert "R-CONF-002" in titles
    assert "R-GIT-001" in titles
    assert "R-CONF-003" in titles
    crit = [f for f in r.findings if f.title.startswith("[R-CONF-001]")]
    assert crit[0].severity.value == "critical"
    assert "DB_PASSWORD" in crit[0].evidence[0].body_snippet.upper()
    assert crit[0].category == "config-exposure"
    assert crit[0].url.endswith("/wp-config.php")


def test_run_checks_no_false_positive_when_excluded(monkeypatch):
    monkeypatch.setattr(eng, "request",
                        lambda url, **k: _resp("Welcome to nginx!", status=200))
    r = YamlRulesEngine().run_checks(_ctx())
    assert r.stats["matches"] == 0
    assert r.findings == []
