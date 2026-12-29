"""Wapiti engine - DAST web application vulnerability scanner.

Wapiti adds capabilities WPScan does not have: real crawling, SQL/XPath
injection, stored XSS, file disclosure (directory traversal / include),
command/code execution, XXE, LDAP injection, HTTP parameter testing,
upload testing and TLS checks. Results are parsed from its JSON report into
internal findings and crawled URLs become endpoints - the raw console output
is never shown as a result.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..config import get_config
from ..parsers.wapiti_parser import parse_wapiti_json
from .base import BaseEngine, ParsedResult, ScanContext

_MODULES = {
    "quick": "xss,sql,timesql,backup,methods,cms",
    "normal": ("xss,sql,timesql,file,exec,xxe,ldap,backup,crlf,methods,"
               "upload,ssrf,csrf,cms,htaccess"),
    "deep": ("xss,sql,timesql,file,exec,xxe,ldap,backup,crlf,methods,"
             "upload,ssrf,csrf,cms,htaccess,shellshock,log4shell,cookie"),
}

_CAPABILITIES = ["crawling", "sqli", "xss", "file_disclosure", "command_execution",
                 "xxe", "ldapi", "params_testing", "upload_testing",
                 "content_discovery", "ssrf"]


class WapitiEngine(BaseEngine):
    name = "wapiti"
    display_name = "Wapiti"
    version = ">= 3.2"
    description = "DAST scanner: crawling, SQLi, XSS, file disclosure, command exec, XXE, LDAPi"
    capabilities = _CAPABILITIES
    command = "wapiti"
    binary_paths = [os.path.expanduser("~/.local/bin/wapiti")]
    requirements = ["wapiti", "python3"]
    default_timeout = 2400
    install_hint = "Install Wapiti: pip install wapiti3"
    supported_profiles = ["quick", "normal", "deep", "custom"]

    def version_command(self) -> List[str]:
        return [self.command, "--version"]

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        cfg = get_config()
        work = Path(cfg.work_dir) / ctx.scan_id
        work.mkdir(parents=True, exist_ok=True)
        report = work / "wapiti.json"
        session = work / "wapiti_session"
        session.mkdir(parents=True, exist_ok=True)
        modules = _MODULES.get(ctx.profile, _MODULES["normal"])
        args = [
            self.command, "-u", ctx.target.base_url,
            "--scope", "folder",
            "-m", modules,
            "-f", "json",
            "-o", str(report),
            "--store-session", str(session),
            "--no-bugreport",
            "--max-scan-time", str(self._max_scan_time(ctx.profile)),
            "--tasks", "4",
            "--max-links-per-page", "120",
            "--max-files-per-dir", "200",
            "--max-parameters", "15",
        ]
        if ctx.profile == "quick":
            args += ["--max-attack-time", "180", "-S", "sneaky"]
        elif ctx.profile == "deep":
            args += ["-S", "aggressive"]
        return args

    def _max_scan_time(self, profile: str) -> int:
        return {"quick": 600, "normal": 2400, "deep": 4200}.get(profile, 2400)

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        cfg = get_config()
        report = Path(cfg.work_dir) / ctx.scan_id / "wapiti.json"
        session = Path(cfg.work_dir) / ctx.scan_id / "wapiti_session"
        raw = ""
        if report.exists():
            try:
                raw = report.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = ""
        if not raw.strip():
            raw = stdout
        return parse_wapiti_json(raw, session_dir=session if session.exists() else None,
                                base_url=ctx.target.base_url)
