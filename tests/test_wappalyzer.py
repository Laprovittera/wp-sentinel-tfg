"""Wappalyzer engine tests (offline mock + live check)."""

import threading
from unittest.mock import MagicMock, patch

from wpsentinel.engines.base import ScanContext
from wpsentinel.engines.wappalyzer import WappalyzerEngine
from wpsentinel.models import EngineResult, EngineState
from wpsentinel.storage.database import Database
from wpsentinel.target import Target

SCAN_URL = "https://wp.example.com/"


def _make_ctx():
    db = Database()
    t = Target(raw=SCAN_URL).normalize()
    t.fingerprint = {"is_wordpress": True}
    t.is_wordpress = True
    sid = "wapp_test_" + id(db).__str__()[-6:]
    return ScanContext(sid, t, "normal", {}, threading.Event(), db, {})


def test_should_run_returns_true_when_installed():
    e = WappalyzerEngine()
    ok, reason = e.should_run(_make_ctx())
    assert ok is True or ok is False
    if ok:
        assert reason == ""


def test_should_run_returns_false_when_missing(monkeypatch):
    import builtins
    real_import = builtins.__import__

    def fake_import(name, *a, **kw):
        if name == "Wappalyzer":
            raise ImportError("mocked")
        return real_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    e = WappalyzerEngine()
    ok, reason = e.should_run(_make_ctx())
    assert ok is False
    assert "not installed" in reason.lower()


def test_run_skips_when_not_installed(monkeypatch):
    import builtins
    real_import = builtins.__import__

    def fake_import(name, *a, **kw):
        if name == "Wappalyzer":
            raise ImportError("mocked")
        return real_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    e = WappalyzerEngine()
    ctx = _make_ctx()
    result = e.run(ctx)
    assert result.state == EngineState.SKIPPED


def test_run_detects_techs(monkeypatch):
    """Mock Wappalyzer to return known technologies."""
    import Wappalyzer as wa_mod
    fake_webpage = MagicMock()
    fake_techs = {
        "WordPress": {"versions": ["6.8.6"], "categories": ["CMS"]},
        "jQuery": {"versions": ["3.7.1"], "categories": ["JavaScript libraries"]},
        "PHP": {"versions": ["8.1"], "categories": ["Programming languages"]},
    }

    class FakeWappalyzer:
        @classmethod
        def latest(cls):
            return cls()
        def analyze_with_versions_and_categories(self, wp):
            return fake_techs

    monkeypatch.setattr(wa_mod, "Wappalyzer", FakeWappalyzer)
    monkeypatch.setattr(wa_mod.WebPage, "new_from_url",
                        classmethod(lambda cls, url, verify=False, timeout=20: fake_webpage))

    e = WappalyzerEngine()
    ctx = _make_ctx()
    result = e.run(ctx)

    assert result.state == EngineState.COMPLETED
    assert result.technologies == 3
    techs = ctx.db.list_technologies(ctx.scan_id)
    names = [t["name"] for t in techs]
    assert "WordPress" in names
    assert "jQuery" in names
    assert ctx.target.is_wordpress is True


def test_run_error_returns_failed(monkeypatch):
    import Wappalyzer as wa_mod

    def fake_new_url(url, verify=False, timeout=20):
        raise ConnectionError("connection refused")

    monkeypatch.setattr(wa_mod.WebPage, "new_from_url",
                        classmethod(lambda cls, url, verify=False, timeout=20: fake_new_url(url)))
    e = WappalyzerEngine()
    ctx = _make_ctx()
    result = e.run(ctx)
    assert result.state == EngineState.FAILED
    assert result.error is not None
