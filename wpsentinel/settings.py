"""Application settings with encrypted secrets.

Two sources of truth are merged:

- the application settings table (SQLite / "Token store"): values managed
  from the UI. Secrets are encrypted at rest with Fernet; the key lives in a
  local file ``data/.settings.key`` (mode 0600). A saved token takes precedence
  so replacing it in the UI takes effect immediately.
- environment variables (e.g. ``WPSCAN_API_TOKEN``): fallback channel for
  CI, containers and systemd when no token is saved in the Token store.

Nothing sensitive is ever written to logs or reports.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.fernet import Fernet, InvalidToken

from .config import PROJECT_ROOT, get_config

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT,
    secret INTEGER DEFAULT 0,
    updated_at REAL
);
"""

_ENV_TOKENS = {
    "wpscan_api": ("WPSCAN_API_TOKEN", "wpscan"),
    "patchstack": ("PATCHSTACK_API_TOKEN", "patchstack"),
    "nvd": ("NVD_API_KEY", "nvd"),
}


def _load_key(db_path: Path) -> bytes:
    key_file = db_path.parent / ".settings.key"
    if key_file.exists():
        raw = key_file.read_bytes().strip()
        if raw:
            return raw
    key = Fernet.generate_key()
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.write_bytes(key)
    try:
        key_file.chmod(0o600)
    except Exception:
        pass
    return key


class SettingsManager:
    """Thread-safe settings store. Uses its own connection (settings are
    read concurrently while scans run)."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.path = Path(db_path) if db_path else get_config().db_path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()
        try:
            self._fernet = Fernet(_load_key(self.path))
        except Exception:
            self._fernet = None

    # ----------------------------------------------------------- raw kv
    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM settings WHERE key=?", (key,)
            ).fetchone()
        if row is None:
            return default
        try:
            return json.loads(row["value"])
        except (ValueError, TypeError):
            return default

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO settings (key,value,secret,updated_at) VALUES (?,?,0,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
                (key, json.dumps(value), _now()),
            )
            self._conn.commit()

    def delete(self, key: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM settings WHERE key=?", (key,))
            self._conn.commit()

    # ------------------------------------------------------- secrets
    def _encrypt(self, value: str) -> str:
        if self._fernet is None:
            return value
        return self._fernet.encrypt(value.encode()).decode()

    def _decrypt(self, value: str) -> str:
        if self._fernet is None:
            return value
        try:
            return self._fernet.decrypt(value.encode()).decode()
        except InvalidToken:
            return ""

    def _secret_row(self, name: str) -> Optional[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(
                "SELECT value FROM settings WHERE key=? AND secret=1", (name,)
            ).fetchone()

    def get_secret(self, name: str) -> Optional[str]:
        """Token resolution: encrypted Token store first, env fallback.

        A token saved from the UI must take effect immediately; WPSCAN_API_TOKEN
        in .env remains the fallback when no token is stored.
        """
        row = self._secret_row(name)
        if row is not None:
            stored = self._decrypt(row["value"])
            if stored:
                return stored
        env_var = _env_name(name)
        if env_var:
            val = _env(env_var)
            if val:
                return val
        return None

    def has_secret(self, name: str) -> bool:
        return bool(self.get_secret(name))

    def set_secret(self, name: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO settings (key,value,secret,updated_at) VALUES (?,?,1,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
                (name, self._encrypt(value), _now()),
            )
            self._conn.commit()

    def clear_secret(self, name: str) -> None:
        self.delete(name)

    def masked(self, name: str) -> Optional[str]:
        """Preview for the UI: never the full token."""
        val = self.get_secret(name)
        if not val:
            return None
        if len(val) <= 8:
            return "*" * len(val)
        return val[:4] + "…" + val[-4:]

    def secret_source(self, name: str) -> str:
        """Where the token comes from (app settings first, env fallback)."""
        row = self._secret_row(name)
        if row is not None and self._decrypt(row["value"]):
            return "app"
        env_var = _env_name(name)
        if env_var and _env(env_var):
            return "environment"
        return "none"

    # -------------------------------------------------- intel settings
    def intel_providers(self) -> List[str]:
        """Enabled provider list: settings override the env default list."""
        override = self.get("intel.providers")
        if isinstance(override, list) and override:
            return override
        return list(get_config().intel_sources)

    def set_intel_providers(self, names: List[str]) -> None:
        self.set("intel.providers", names)

    def intel_enabled(self) -> bool:
        val = self.get("intel.enabled")
        if val is None:
            return get_config().intel_enabled
        return bool(val)

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass


def _now() -> float:
    import time
    return time.time()


def _env(name: str) -> Optional[str]:
    import os
    return os.environ.get(name)


def _env_name(secret_name: str) -> str:
    for env_var, key in _ENV_TOKENS.values():
        if key == secret_name:
            return env_var
    return f"{secret_name.upper()}_TOKEN"


_settings_singleton: Optional[SettingsManager] = None
_settings_lock = threading.Lock()


def get_settings() -> SettingsManager:
    global _settings_singleton
    with _settings_lock:
        if _settings_singleton is None:
            _settings_singleton = SettingsManager()
        return _settings_singleton
