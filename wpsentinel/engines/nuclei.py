"""Nuclei engine - YAML-template vulnerability scanner."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List, Optional

from ..config import get_config
from ..parsers.nuclei_parser import parse_nuclei_jsonl
from .base import BaseEngine, ParsedResult, ScanContext


class NucleiEngine(BaseEngine):
    name = "nuclei"
    display_name = "Nuclei"
    version = ">= 3.x"
    description = "Fast template-based vulnerability scanner"
    capabilities = ['vuln_detection', 'exposure', 'sqli', 'xss', 'file_disclosure', 'cve_detection']
    command = "nuclei"
    binary_paths = [os.path.expanduser("~/.local/bin/nuclei")]
    requirements = ["nuclei", "nuclei-templates"]
    default_timeout = 1200
    install_hint = ("Install nuclei: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest "
                    "or download from GitHub releases. Templates: nuclei -update-templates")

    def version_command(self) -> List[str]:
        return [self.command, "-version"]

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "nuclei.jsonl"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        args = [
            self.command,
            "-u", ctx.target.base_url,
            "-jsonl", "-o", str(out_file),
            "-silent",
            "-stats", "-stats-json",
            "-concurrency", str(cfg.nuclei_concurrency),
            "-timeout", str(cfg.http_timeout + 5),
            "-retries", "2",
        ]
        if ctx.profile == "quick":
            args += ["-tags", "wordpress,wp,tech,exposure"]
        elif ctx.profile in ("normal", "deep"):
            args += ["-severity", "low,medium,high,critical"]
        return args

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "nuclei.jsonl"
        raw = ""
        if out_file.exists():
            try:
                raw = out_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = stdout
        if not raw.strip():
            return ParsedResult(summary="nuclei produced no matches",
                                stats={"matches": 0})
        return parse_nuclei_jsonl(raw, ctx.target.base_url)
