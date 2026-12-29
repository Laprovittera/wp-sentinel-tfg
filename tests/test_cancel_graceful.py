"""Regression tests: scans must not strand after backend restarts.

- POST /api/scans/{id}/cancel must not 404 for a scan that exists but whose
  runner thread is gone (old behaviour after a restart); it must mark the
  stranded active scan `cancelled`.
- Orchestrator.shutdown() must cancel all runners.
"""

import threading

from fastapi.testclient import TestClient

from wpsentinel.core.orchestrator import Orchestrator, ScanRunner
from wpsentinel.storage.database import Database
from wpsentinel.web import backend
from wpsentinel.web.backend import app


def _make_db(tmp_path) -> Database:
    return Database(str(tmp_path / "t.db"))


def _monkeypatch_db(monkeypatch, db: Database):
    monkeypatch.setattr(backend, "get_db", lambda: db)
    orch = Orchestrator(db)
    monkeypatch.setattr(backend, "get_orchestrator", lambda: orch)
    return orch


def test_cancel_of_scan_without_runner_is_200_and_marks_cancelled(tmp_path, monkeypatch):
    db = _make_db(tmp_path)
    _monkeypatch_db(monkeypatch, db)
    with TestClient(app) as client:
        db.create_scan("s1", "https://example.com/", "example.com", "https",
                       "normal", status="running")
        # created AFTER startup recovery ran -> no stale-scan flipping
        r = client.post("/api/scans/s1/cancel")
    assert r.status_code == 200
    assert r.json() == {"cancelled": True}
    assert db.get_scan("s1")["status"] == "cancelled"


def test_stranded_after_restart_returns_200_not_404(tmp_path, monkeypatch):
    db = _make_db(tmp_path)
    _monkeypatch_db(monkeypatch, db)
    db.create_scan("s-stale", "https://example.com/", "example.com", "https",
                   "normal", status="running")
    with TestClient(app) as client:
        # startup recovery behaved like the old hard-kill: scan is now failed
        assert db.get_scan("s-stale")["status"] == "failed"
        r = client.post("/api/scans/s-stale/cancel")
    assert r.status_code == 200
    # 404 was the old bug; now the UI gets a sane answer for the existing scan
    assert r.json() == {"cancelled": False, "status": "failed"}


def test_cancel_that_actually_runs_still_works(tmp_path, monkeypatch):
    db = _make_db(tmp_path)
    orch = _monkeypatch_db(monkeypatch, db)
    db.create_scan("s2", "https://example.com/", "example.com", "https", "normal",
                   status="running")
    runner = ScanRunner(db, "s2")
    orch.runners["s2"] = runner
    with TestClient(app) as client:
        r = client.post("/api/scans/s2/cancel")
    assert r.status_code == 200
    assert r.json() == {"cancelled": True}
    assert runner.cancel_event.is_set()


def test_cancel_of_missing_scan_still_404(tmp_path, monkeypatch):
    db = _make_db(tmp_path)
    _monkeypatch_db(monkeypatch, db)
    with TestClient(app) as client:
        r = client.post("/api/scans/does-not-exist/cancel")
    assert r.status_code == 404


def test_cancel_of_finished_scan_returns_200_status(tmp_path, monkeypatch):
    db = _make_db(tmp_path)
    _monkeypatch_db(monkeypatch, db)
    db.create_scan("s3", "https://example.com/", "example.com", "https", "normal",
                   status="completed")
    with TestClient(app) as client:
        r = client.post("/api/scans/s3/cancel")
    assert r.status_code == 200
    assert r.json() == {"cancelled": False, "status": "completed"}


def test_shutdown_cancels_all_runners(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    orch = Orchestrator(db)
    for i in range(3):
        runner = ScanRunner(db, f"s{i}")
        orch.runners[f"s{i}"] = runner
    orch.shutdown(timeout=0.1)
    assert all(r.cancel_event.is_set() for r in orch.runners.values())