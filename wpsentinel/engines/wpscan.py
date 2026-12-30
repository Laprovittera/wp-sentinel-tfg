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
    # CMSScanner/WPScan exit codes: 0 = clean, 5 = vulnerable. Codes 1-4
    # are CLI/interrupt/unhandled/error exits and must never be reported as
    # a completed scan (4 = scan did not finish, e.g. missing database).
    success_exit_codes = (0, 5)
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


def _legacy_abort_reason(row: Dict[str, Any]) -> str:
    stats = row.get("stats") if isinstance(row.get("stats"), dict) else {}
    reason = str(stats.get("scan_aborted") or "").strip()
    if reason:
        return reason
    # Older databases persisted the final state as completed; the JSON output
    # next to output_file still carries the exact scan_aborted reason.
    out = row.get("output_file")
    if out:
        p = Path(str(out))
        for cand in (p.with_name("wpscan.json"), p):
            try:
                if not cand.is_file():
                    continue
                parsed = json.loads(cand.read_text(encoding="utf-8", errors="replace"))
                if isinstance(parsed, list) and parsed:
                    parsed = parsed[0]
                if isinstance(parsed, dict) and parsed.get("scan_aborted"):
                    return str(parsed["scan_aborted"]).strip()
            except Exception:
                continue
    exit_code = row.get("exit_code")
    if exit_code == 4:
        return ("WPScan scan did not finish (exit code 4: ERROR; "
                "database missing or update required)")
    return f"WPScan scan did not finish (exit code {exit_code})"


def normalize_engine_result(row: Dict[str, Any]) -> Dict[str, Any]:
    """Repair legacy rows where an aborted/failed WPScan was marked completed."""
    if not isinstance(row, dict) or row.get("engine") != "wpscan":
        return row
    if row.get("state") != "completed":
        return row
    exit_code = row.get("exit_code")
    if exit_code in (None, 0, 5):
        return row
    reason = _legacy_abort_reason(row)
    row["state"] = "failed"
    if not row.get("error"):
        row["error"] = reason
    summary = str(row.get("summary") or "")
    if not summary or summary.startswith("0 findings, 0 technologies"):
        row["summary"] = f"WPScan failed: {reason}"
    stats = dict(row.get("stats") or {})
    stats["scan_aborted"] = reason
    stats["aborted"] = True
    row["stats"] = stats
    return row
