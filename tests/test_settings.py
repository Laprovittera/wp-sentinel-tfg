"""Settings manager tests (encrypted secret store)."""

import os
import tempfile
from pathlib import Path

from wpsentinel.settings import SettingsManager


def _make():
    tmp = tempfile.mkdtemp()
    return SettingsManager(Path(tmp) / "settings.db")


def test_set_get_clear_secret_roundtrip():
    s = _make()
    assert not s.has_secret("wpscan_api")
    s.set_secret("wpscan_api", "tok_0123456789abcdef")
    assert s.get_secret("wpscan_api") == "tok_0123456789abcdef"
    assert s.secret_source("wpscan_api") == "app"
    m = s.masked("wpscan_api")
    assert "tok_" in m and "0123456789abcdef" not in m
    s.clear_secret("wpscan_api")
    assert not s.has_secret("wpscan_api")


def test_secret_is_encrypted_at_rest(monkeypatch):
    tmp = tempfile.mkdtemp()
    path = Path(tmp) / "settings.db"
    s = SettingsManager(path)
    s.set_secret("wpscan_api", "super-secret-token-value")
    s.close()
    raw = path.read_bytes()
    assert b"super-secret-token-value" not in raw
    # reopening decrypts fine
    s2 = SettingsManager(path)
    assert s2.get_secret("wpscan_api") == "super-secret-token-value"


def test_token_store_takes_precedence_over_env(monkeypatch):
    monkeypatch.setenv("WPSCAN_API_TOKEN", "env-token-OLD")
    s = _make()
    s.set_secret("wpscan_api", "db-token-NEW1")
    assert s.get_secret("wpscan_api") == "db-token-NEW1"
    assert s.secret_source("wpscan_api") == "app"


def test_env_is_fallback_when_store_empty(monkeypatch):
    monkeypatch.setenv("WPSCAN_API_TOKEN", "env-token-FALLBACK")
    s = _make()
    assert s.get_secret("wpscan_api") == "env-token-FALLBACK"
    assert s.secret_source("wpscan_api") == "environment"


def test_replacing_token_decrypts_new_last_four_chars():
    s = _make()
    s.set_secret("wpscan_api", "wpscan-old-token-AAAA")
    s.set_secret("wpscan_api", "wpscan-new-token-BBBB")
    stored = s.get_secret("wpscan_api")
    assert stored is not None and stored[-4:] == "BBBB"
    assert stored != "wpscan-old-token-AAAA"
    assert s.secret_source("wpscan_api") == "app"


def test_intel_providers_roundtrip():
    s = _make()
    s.set_intel_providers(["nvd", "cveorg"])
    assert s.intel_providers() == ["nvd", "cveorg"]
