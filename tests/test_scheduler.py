"""Smart scheduler and capability matrix tests."""

import threading

from wpsentinel.engines.base import ScanContext
from wpsentinel.target import Target


class _StubEngine:
    def __init__(self, installed=True):
        self._installed = installed

    def is_installed(self):
        return self._installed


def _ctx(profile):
    t = Target(raw="http://127.0.0.1:9999/").normalize()
    t.fingerprint = {"is_wordpress": True}
    return ScanContext(scan_id="t", target=t, profile=profile, scan_config={},
                       cancel_event=threading.Event(), db=None, engine_outputs={})


def _scheduler(profile, monkeypatch, wapiti_installed=True):
    def fake_get(name):
        if name == "wapiti":
            return _StubEngine(wapiti_installed)
        return _StubEngine(True)
    monkeypatch.setattr("wpsentinel.core.scheduler.get_engine", fake_get)
    from wpsentinel.core.scheduler import Scheduler
    return Scheduler(_ctx(profile), profile)


def test_normal_drops_overlapping_engines(monkeypatch):
    s = _scheduler("normal", monkeypatch)
    flat = [i["engine"] for st in s.plan for i in st]
    assert "wapiti" in flat
    assert "katana" not in flat
    assert "dalfox" not in flat
    assert "sqlmap" not in flat
    reasons = " ".join(d["reason"] for d in s.decisions)
    assert "crawling" in reasons or "XSS" in reasons or "SQL" in reasons


def test_normal_keeps_engines_when_wapiti_missing(monkeypatch):
    s = _scheduler("normal", monkeypatch, wapiti_installed=False)
    flat = [i["engine"] for st in s.plan for i in st]
    assert "katana" in flat
    assert "dalfox" in flat
    assert "sqlmap" in flat
    # wfuzz is still dropped: ffuf is installed and covers fuzzing
    assert "wfuzz" not in flat
    assert [d["engine"] for d in s.decisions] == ["wfuzz"]


def test_deep_keeps_everything(monkeypatch):
    s = _scheduler("deep", monkeypatch)
    flat = [i["engine"] for st in s.plan for i in st]
    for name in ("katana", "dalfox", "sqlmap", "passive_sources", "wapiti", "tls_config"):
        assert name in flat
    assert "subfinder" not in flat  # lo invoca passive_sources internamente
    assert s.decisions == []


def test_custom_profile_not_deduped(monkeypatch):
    s = _scheduler("custom", monkeypatch)
    assert s.decisions == []


def test_capability_matrix(monkeypatch):
    from wpsentinel.engines.capabilities import capability_status, capabilities_by_engine
    matrix = capability_status()
    by_cap = {m["capability"]: m for m in matrix}
    assert "sqli" in by_cap
    assert by_cap["sqli"]["description"]
    by_engine = capabilities_by_engine()
    assert "wapiti" in by_engine
    assert "crawling" in by_engine["wapiti"]
    assert "subfinder" in by_engine
    assert "subdomain_enum" in by_engine["subfinder"]


def test_covered_capabilities_counts_only_completed():
    from wpsentinel.engines.capabilities import covered_capabilities, missing_capabilities
    results = [
        {"engine": "wapiti", "state": "completed", "findings": 3},
        {"engine": "katana", "state": "completed", "findings": 0},
        {"engine": "subfinder", "state": "not_installed", "findings": 0},
        {"engine": "nmap", "state": "failed", "findings": 0},
    ]
    covered = covered_capabilities(results)
    assert "crawling" in covered
    assert "subfinder" not in {e for v in covered.values() for e in v["engines"]}
    missing = missing_capabilities(covered)
    assert "subdomain_enum" in missing  # subfinder never ran


def test_plan_engine_names_serializes_plan_dicts_for_sse():
    from wpsentinel.core.scheduler import plan_engine_names
    plan = [[{"engine": "nmap"}, {"engine": "httpx"}],
            [{"engine": "wpscan"}]]
    assert plan_engine_names(plan) == [["nmap", "httpx"], ["wpscan"]]
    assert plan_engine_names([]) == []
