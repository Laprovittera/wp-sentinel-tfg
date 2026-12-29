"""WPScan engine - WordPress vulnerability scanner.

Uses ``wpscan --format json``. The API token comes from the environment
(``WPSCAN_API_TOKEN``) or, if absent, from the encrypted application
settings. WITHOUT a token WPScan still runs - component/version detection
still works, but WPvulndb lookups are unavailable and the engine explicitly
reports the degraded capability. Having the WPScan CLI installed does NOT
mean the vulnerability database is available; the token is the gate.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..config import get_config
from ..parsers.wpscan_parser import parse_wpscan_json, parse_wpscan_jsonl
from ..settings import get_settings
from .base import BaseEngine, ParsedResult, ScanContext

API_TOKEN_HINT = ("WPScan CLI installed, but no API token is configured - "
                  "vulnerability intelligence is limited to the local database. "
                  "Add WPSCAN_API_TOKEN to .env or configure it under "
                  "Settings > Vulnerability Intelligence.")


class WpscanEngine(BaseEngine):
    name = "wpscan"
    display_name = "WPScan"
    version = ">= 3.8"
    description = "WordPress vulnerability scanner (plugin/theme/user enumeration + WPvulndb)"
    capabilities = ['wordpress_detection', 'plugin_enum', 'theme_enum', 'user_enum', 'vuln_detection', 'config_backup']
    command = "wpscan"
    binary_paths = [os.path.expanduser("~/.local/bin/wpscan")]
    requirements = ["wpscan", "ruby"]
    default_timeout = 900
    # WPScan exits 0 = clean, 1/3/4/5 = vulnerabilities found (core/theme/
    # plugin) - all are successful completed scans; 2 = scan aborted.
    success_exit_codes = (0, 1, 3, 4, 5, None)
    install_hint = ("Install WPScan: sudo gem install wpscan  (Kali: sudo apt install "
                    "wpscan). Free API token: https://wpscan.com/profile")

    def version_command(self) -> List[str]:
        return [self.command, "--version"]

    def api_token(self) -> Optional[str]:
        return get_settings().get_secret("wpscan_api")

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        cfg = get_config()
        if not ctx.fingerprint.get("is_wordpress"):
            return None
        out_file = Path(cfg.work_dir) / ctx.scan_id / "wpscan.json"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        url = ctx.target.base_url
        login_url = ctx.scan_config.get("wp_login_url")
        if login_url:
            url = login_url.rstrip("/")
        args = [
            self.command, "--url", url,
            "--no-update",
            "--format", "json",
            "--output", str(out_file),
            "--random-user-agent",
            "--max-threads", "4",
            "--detection-mode", "mixed",
        ]
        wp_user = ctx.scan_config.get("wp_user")
        wp_pass = ctx.scan_config.get("wp_password")
        if wp_user and wp_pass:
            args += ["--username", wp_user, "--password", wp_pass]
            ctx.log("WPScan: authenticated scan with provided credentials",
                    engine=self.name)
        token = self.api_token()
        if token:
            args.append("--api-token")
            args.append(token)
        else:
            ctx.log("WPScan API token not configured - vulnerability database "
                    "lookups are DISABLED (components/versions still detected)",
                    engine=self.name)
        if ctx.profile == "deep":
            args += ["--plugins-detection", "aggressive"]
        return args

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "wpscan.json"
        raw = ""
        if out_file.exists():
            try:
                raw = out_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = stdout
        if not raw.strip():
            raw = stdout
        if not raw.strip():
            return ParsedResult(summary="wpscan produced no output",
                                stats={"note": "output file empty"})
        try:
            if raw.strip().startswith("["):
                return parse_wpscan_json(raw, ctx.target.base_url)
            doc = json.loads(raw)
            if isinstance(doc, dict) and "plugins" in doc:
                return parse_wpscan_json(raw, ctx.target.base_url)
            return parse_wpscan_json(raw, ctx.target.base_url)
        except json.JSONDecodeError:
            return parse_wpscan_jsonl(raw, ctx.target.base_url)

    def build_env(self, ctx: ScanContext) -> Optional[Dict[str, str]]:
        token = self.api_token()
        if not token:
            return None
        return {"WPSCAN_API_TOKEN": token}
