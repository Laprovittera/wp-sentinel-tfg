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


def test_env_takes_precedence(monkeypatch):
    monkeypatch.setenv("WPSCAN_API_TOKEN", "env-token")
    s = _make()
    s.set_secret("wpscan_api", "db-token")
    assert s.get_secret("wpscan_api") == "env-token"
    assert s.secret_source("wpscan_api") == "environment"


def test_intel_providers_roundtrip():
    s = _make()
    s.set_intel_providers(["nvd", "cveorg"])
    assert s.intel_providers() == ["nvd", "cveorg"]
