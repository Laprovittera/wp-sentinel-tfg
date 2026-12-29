"""Fleet pipeline tests (no live network)."""

import threading

from wpsentinel import core as fleet_mod
from wpsentinel.core import fleet as fleet
from wpsentinel.core.fleet import (discover_hosts, expand_fleet, fleet_options,
                                   probe_host)
from wpsentinel.engines.base import ScanContext
from wpsentinel.models import Evidence, Finding
from wpsentinel.net import HttpResult
from wpsentinel.storage.database import Database
from wpsentinel.target import Target


def _mkdb(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    db.create_scan("parent-1", "https://example.com/", "example.com", "https",
                   "quick", {"fleet": True, "fleet_depth": 1, "authorized": True})
    db.save_target({
        "scan_id": "parent-1", "raw": "https://example.com/", "host": "example.com",
        "scheme": "https", "is_wordpress": True, "authorized": True,
    })
    f = Finding(
        id="s1", scan_id="parent-1", title="subfinder: subdomain blog.example.com",
        description="Discovered subdomain", severity="info",
        confidence="medium", status="detected", category="recon",
        url="https://blog.example.com/",
        evidence=[Evidence(type="dns", description="subdomain record",
                           body_snippet="blog.example.com (source: crtsh)")],
    ).to_dict()
    db.add_finding("parent-1", f)
    return db


def _resp(body, status=200, url="https://x/"):
    return HttpResult(ok=status < 400, status_code=status, headers={},
                      body=body, final_url=url)


def test_fleet_options_defaults():
    opts = fleet_options({})
    assert opts["enabled"] is False
    assert opts["max_targets"] == 10
    assert opts["depth"] == 1
    opts2 = fleet_options({"fleet": True, "fleet_max_targets": 3, "fleet_depth": 2})
    assert opts2["enabled"] is True
    assert opts2["max_targets"] == 3
    assert opts2["depth"] == 2


def test_discover_hosts(tmp_path):
    db = _mkdb(tmp_path)
    hosts = discover_hosts("parent-1", db)
    assert "blog.example.com" in hosts
    assert "example.com" not in hosts  # own target host excluded


def test_probe_host_detects_wordpress(monkeypatch):
    def fake_request(url, **k):
        return _resp('<html><head><meta name="generator" content="WordPress 6.4.2"></head>'
                     '<body><a href="/wp-login.php">login</a> wp-content</body></html>',
                     url=url)
    monkeypatch.setattr(fleet, "request", fake_request)
    p = probe_host("blog.example.com")
    assert p["reachable"] is True
    assert p["wp"] is True
    assert "wp-content" in p["markers"] or "wp-login" in p["markers"]


def test_probe_host_skips_non_wordpress(monkeypatch):
    monkeypatch.setattr(fleet, "request",
                        lambda url, **k: _resp("<html>plain site</html>", url=url))
    p = probe_host("plain.example.com")
    assert p["reachable"] is True
    assert p["wp"] is False


def test_expand_fleet_spawns_children(tmp_path, monkeypatch):
    db = _mkdb(tmp_path)
    started = []

    def fake_request(url, **k):
        if "plain" in url:
            return _resp("<html>plain</html>", url=url)
        return _resp('<html>wp-content wp-login wordpress</html>', url=url)
    monkeypatch.setattr(fleet, "request", fake_request)

    def fake_start(target, profile="normal", authorized=False,
                   assume_scheme=None, config=None):
        sid = f"child-{len(started)}"
        started.append({"target": target, "profile": profile, "config": config,
                        "authorized": authorized})
        db.create_scan(sid, target, target.split("//")[1], assume_scheme or "https",
                       profile, config)
        return sid

    res = expand_fleet("parent-1", db, fake_start)
    assert res["enabled"] is True
    assert res["probed"] == 1
    assert res["wp_found"] == 1
    assert len(res["spawned"]) == 1
    assert res["spawned"][0]["host"] == "blog.example.com"
    assert started[0]["config"]["parent"] == "parent-1"
    assert started[0]["config"]["fleet_depth"] == 0
    assert started[0]["authorized"] is True
    children = db.list_fleet_children("parent-1")
    assert len(children) == 1
    assert children[0]["config"]["parent"] == "parent-1"


def test_expand_fleet_respects_cap(tmp_path, monkeypatch):
    db = Database(str(tmp_path / "t.db"))
    db.create_scan("p2", "https://example.com/", "example.com", "https",
                   "quick", {"fleet": True, "fleet_depth": 1,
                             "fleet_max_targets": 1, "authorized": True})
    db.save_target({"scan_id": "p2", "host": "example.com", "is_wordpress": True,
                    "authorized": True})
    for i, sub in enumerate(("a", "b")):
        f = Finding(
            id=f"s{i}", scan_id="p2", title=f"subfinder: subdomain {sub}.example.com",
            description="d", severity="info", confidence="medium",
            status="detected", category="recon", url=f"https://{sub}.example.com/",
            evidence=[Evidence(type="dns", description="d", body_snippet="d")],
        ).to_dict()
        db.add_finding("p2", f)

    monkeypatch.setattr(fleet, "request",
                        lambda url, **k: _resp("<html>wp-content wordpress</html>", url=url))
    started = []
    def fake_start(target, profile="normal", authorized=False,
                   assume_scheme=None, config=None):
        sid = f"c{len(started)}"
        started.append(target)
        return sid

    res = expand_fleet("p2", db, fake_start)
    assert res["wp_found"] == 1
    assert len(res["spawned"]) == 1
    assert len(started) == 1
    assert any(s["reason"] == "fleet cap reached" for s in res["skipped"])


def test_expand_fleet_disabled_when_depth_zero(tmp_path, monkeypatch):
    db = Database(str(tmp_path / "t.db"))
    db.create_scan("p3", "https://example.com/", "example.com", "https",
                   "quick", {"fleet": True, "fleet_depth": 0, "authorized": True})
    db.save_target({"scan_id": "p3", "host": "example.com", "is_wordpress": True})
    res = expand_fleet("p3", db, lambda *a, **k: "nope")
    assert res["enabled"] is False


def test_runner_fleet_expand_glue(tmp_path, monkeypatch):
    """ScanRunner._fleet_expand drives expand_fleet via the orchestrator."""
    from wpsentinel.core.orchestrator import ScanRunner
    db = _mkdb(tmp_path)
    monkeypatch.setattr(fleet, "request",
                        lambda url, **k: _resp("<html>wp-content wordpress</html>",
                                               url=url))
    runner = ScanRunner(db, "parent-1")
    created = []

    class FakeOrch:
        def start_scan(self, target, profile="normal", selected=None,
                       excluded=None, authorized=False, assume_scheme=None,
                       config=None):
            sid = f"child-{len(created)}"
            created.append((target, config))
            db.create_scan(sid, target, target.split("//")[1], assume_scheme or "https",
                           profile, config)
            return sid

    runner.orchestrator = FakeOrch()
    t = Target(raw="https://example.com/").normalize()
    ctx = ScanContext("parent-1", t, "quick",
                      {"selected": None, "excluded": None, "authorized": True,
                       "fleet": True, "fleet_depth": 1},
                      threading.Event(), db, {})
    runner._fleet_expand(ctx)
    assert len(created) == 1
    assert created[0][1]["parent"] == "parent-1"
    scan = db.get_scan("parent-1")
    summary = scan["config"].get("fleet_summary")
    assert summary["spawned"] == 1
    assert summary["children"] == ["child-0"]


def test_fleet_no_toca_hosts_sin_autorizacion(tmp_path, monkeypatch):
    # Sin autorización no se hace el probe HTTP de candidatos de la flota.
    db = Database(str(tmp_path / "unauthorized.db"))
    db.create_scan("unauth", "https://example.com/", "example.com", "https",
                   "normal", {"fleet": True, "fleet_depth": 1, "authorized": False})
    db.save_target({"scan_id": "unauth", "host": "example.com", "authorized": False})
    db.add_finding("unauth", Finding(
        id="sub-1", scan_id="unauth", title="subfinder: subdomain blog.example.com",
        description="candidate", severity="info", confidence="medium",
        status="detected", category="recon").to_dict())
    monkeypatch.setattr(fleet, "probe_host",
                        lambda host: (_ for _ in ()).throw(AssertionError("target probed")))

    result = expand_fleet("unauth", db, lambda *a, **k: "unexpected-child")

    assert result["enabled"] is False
    assert result["spawned"] == []
    assert result["reason"] == "authorization not confirmed; fleet probes skipped"
