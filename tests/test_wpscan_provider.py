"""WPScan API provider contract (header, endpoint and messages)."""

from wpsentinel.core.intelligence import sources
from wpsentinel.core.intelligence.sources import ProviderRateLimited, WPScanProvider


class _Resp:
    def __init__(self, status_code):
        self.status_code = status_code


def _provider(monkeypatch):
    p = WPScanProvider()
    monkeypatch.setattr(p, "token", lambda: "SECRET-TEST-TOKEN")
    return p


def test_wpscan_uses_token_header_and_status_endpoint(monkeypatch):
    p = _provider(monkeypatch)
    call = {}

    def fake_get(url, **kw):
        call["url"] = url
        call["headers"] = kw.get("headers")
        return _Resp(200)

    monkeypatch.setattr(p, "_get", fake_get)
    ok, message = p.test_connection()
    assert ok is True
    assert call["url"] == "https://wpscan.com/api/v3/status"
    assert call["headers"]["Authorization"] == "Token token=SECRET-TEST-TOKEN"
    assert message == "connection OK"


def test_wpscan_401_403_reports_invalid_token(monkeypatch):
    p = _provider(monkeypatch)
    for status in (401, 403):
        monkeypatch.setattr(p, "_get", lambda url, **kw: _Resp(status))
        ok, message = p.test_connection()
        assert ok is False
        assert "token rejected" in message
        assert "401/403" in message
        assert "429" not in message


def test_wpscan_429_reports_daily_limit(monkeypatch):
    p = _provider(monkeypatch)

    def fake_get(url, **kw):
        raise ProviderRateLimited("rate limited")

    monkeypatch.setattr(p, "_get", fake_get)
    ok, message = p.test_connection()
    assert ok is False
    assert "429" in message
    assert "daily" in message.lower()
    assert "token rejected" not in message
