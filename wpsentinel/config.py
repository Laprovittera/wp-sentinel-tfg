"""Central configuration.

Values are read from environment variables (a `.env` file is loaded on top
of the process environment when present). Secret/API keys live in the
environment, never in source code.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

try:
    from dotenv import load_dotenv
except Exception:  # pragma: no cover - dotenv optional
    def load_dotenv(*_a, **_k):  # type: ignore
        return None


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"
load_dotenv(DEFAULT_ENV_FILE)


def _env(name: str, default: Optional[str] = None) -> Optional[str]:
    return os.environ.get(name, default)


def _env_int(name: str, default: int) -> int:
    try:
        return int(_env(name, "") or default)
    except (TypeError, ValueError):
        return default


def _env_bool(name: str, default: bool) -> bool:
    val = _env(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _env_list(name: str, default: Optional[List[str]] = None) -> List[str]:
    val = _env(name)
    if not val:
        return list(default or [])
    return [p.strip() for p in val.split(",") if p.strip()]


@dataclass
class Config:
    host: str = "127.0.0.1"
    port: int = 8000

    default_timeout: int = 180
    max_concurrency: int = 3
    max_scan_duration: int = 3600

    db_path: Path = PROJECT_ROOT / "data" / "wpsentinel.db"
    reports_dir: Path = PROJECT_ROOT / "reports"
    logs_dir: Path = PROJECT_ROOT / "logs"
    work_dir: Path = PROJECT_ROOT / "work"

    wpscan_api_token: Optional[str] = None
    wpscan_api_base: str = "https://wpscan.com/api/v3"
    patchstack_api_token: Optional[str] = None
    nvd_api_key: Optional[str] = None

    intel_enabled: bool = True
    intel_sources: List[str] = field(default_factory=list)

    proxy: Optional[str] = None
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/126.0 Safari/537.36"
    )
    http_timeout: int = 20
    max_redirects: int = 5

    extra_wordlist: Optional[Path] = None
    nuclei_concurrency: int = 25

    http_extra_headers: Dict[str, str] = field(default_factory=dict)

    scan_storage_limit: int = 1000
    keep_output_days: int = 30

    fleet_enabled: bool = False
    fleet_max_targets: int = 10

    rules_dir: Optional[Path] = None

    allow_any_profile: bool = True

    @classmethod
    def from_env(cls) -> "Config":
        c = cls()
        c.host = _env("HOST", c.host) or c.host
        c.port = _env_int("PORT", c.port)
        c.default_timeout = _env_int("DEFAULT_TIMEOUT", c.default_timeout)
        c.max_concurrency = _env_int("MAX_CONCURRENCY", c.max_concurrency)
        c.max_scan_duration = _env_int("MAX_SCAN_DURATION", c.max_scan_duration)
        c.wpscan_api_token = _env("WPSCAN_API_TOKEN")
        c.wpscan_api_base = _env("WPSCAN_API_BASE", c.wpscan_api_base) or c.wpscan_api_base
        c.patchstack_api_token = _env("PATCHSTACK_API_TOKEN")
        c.nvd_api_key = _env("NVD_API_KEY")
        c.scan_storage_limit = _env_int("SCAN_STORAGE_LIMIT", c.scan_storage_limit)
        c.keep_output_days = _env_int("KEEP_OUTPUT_DAYS", c.keep_output_days)
        c.fleet_enabled = _env_bool("FLEET_ENABLED", c.fleet_enabled)
        c.fleet_max_targets = _env_int("FLEET_MAX_TARGETS", c.fleet_max_targets)
        rules_dir = _env("RULES_DIR")
        if rules_dir:
            c.rules_dir = Path(rules_dir).expanduser()
        c.intel_enabled = _env_bool("INTEL_ENABLED", True)
        c.intel_sources = _env_list("INTEL_SOURCES", [
            "nvd", "cveorg", "github_advisories", "wpscan_api",
            "patchstack", "wordpress_org",
        ])
        c.proxy = _env("HTTP_PROXY")
        c.nuclei_concurrency = _env_int("NUCLEI_CONCURRENCY", 25)
        c.http_timeout = _env_int("HTTP_TIMEOUT", c.http_timeout)
        db = _env("DB_PATH")
        if db:
            c.db_path = Path(db).expanduser()
        reps = _env("REPORTS_DIR")
        if reps:
            c.reports_dir = Path(reps).expanduser()
        wl = _env("EXTRA_WORDLIST")
        if wl:
            c.extra_wordlist = Path(wl).expanduser()
        return c

    def ensure_dirs(self) -> None:
        for p in (self.db_path.parent, self.reports_dir, self.logs_dir, self.work_dir):
            p.mkdir(parents=True, exist_ok=True)


_config_singleton: Optional[Config] = None


def get_config() -> Config:
    global _config_singleton
    if _config_singleton is None:
        _config_singleton = Config.from_env()
    return _config_singleton
