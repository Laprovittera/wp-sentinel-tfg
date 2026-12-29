"""WhatWeb engine - website fingerprinting / technology identification."""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

from ..config import get_config
from ..parsers.whatweb_parser import parse_whatweb_json
from .base import BaseEngine, ParsedResult, ScanContext


class WhatwebEngine(BaseEngine):
    name = "whatweb"
    display_name = "WhatWeb"
    version = ">= 0.5"
    description = "Website fingerprinting and technology identification"
    capabilities = ['tech_detection', 'wordpress_detection', 'recon']
    command = "whatweb"
    binary_paths = [os.path.expanduser("~/.local/bin/whatweb")]
    requirements = ["whatweb", "ruby"]
    default_timeout = 240
    install_hint = "Install whatweb: sudo apt install whatweb  (requires Ruby)"

    def version_command(self) -> List[str]:
        return [self.command, "--version"]

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "whatweb.json"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        return [
            self.command,
            f"--log-json={out_file}",
            "--no-errors",
            "-a", "3",
            ctx.target.base_url,
        ]

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "whatweb.json"
        raw = ""
        if out_file.exists():
            try:
                raw = out_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = stdout
        if not raw.strip():
            raw = stdout
        if not raw.strip():
            return ParsedResult(summary="whatweb produced no output")
        return parse_whatweb_json(raw)
