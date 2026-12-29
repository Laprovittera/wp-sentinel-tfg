"""wafw00f engine - Web Application Firewall fingerprinting."""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

from ..config import get_config
from ..parsers.wafw00f_parser import parse_wafw00f_json
from .base import BaseEngine, ParsedResult, ScanContext


class Wafw00fEngine(BaseEngine):
    name = "wafw00f"
    display_name = "wafw00f"
    version = ">= 2.x"
    description = "Web Application Firewall fingerprinting"
    capabilities = ['waf_detection', 'tech_detection']
    command = "wafw00f"
    binary_paths = [os.path.expanduser("~/.local/bin/wafw00f")]
    requirements = ["wafw00f"]
    default_timeout = 180
    install_hint = "Install wafw00f: pip install wafw00f  (Kali: sudo apt install wafw00f)"

    def version_command(self) -> List[str]:
        return [self.command, "--version"]

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "wafw00f.json"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        return [
            self.command, ctx.target.base_url,
            "-f", "json", "-o", str(out_file),
        ]

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "wafw00f.json"
        raw = ""
        if out_file.exists():
            try:
                raw = out_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = stdout
        if not raw.strip():
            raw = stdout
        if not raw.strip():
            return ParsedResult(summary="wafw00f produced no output")
        return parse_wafw00f_json(raw)
