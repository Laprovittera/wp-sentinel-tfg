"""Katana engine - crawling / endpoint discovery."""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

from ..config import get_config
from ..parsers.katana_parser import parse_katana_jsonl
from .base import BaseEngine, ParsedResult, ScanContext


class KatanaEngine(BaseEngine):
    name = "katana"
    display_name = "Katana"
    version = ">= 1.x"
    description = "Next-generation crawler for endpoint discovery"
    capabilities = ['crawling', 'content_discovery', 'params_testing']
    command = "katana"
    binary_paths = [os.path.expanduser("~/.local/bin/katana")]
    requirements = ["katana"]
    default_timeout = 900
    install_hint = "Install katana: go install github.com/projectdiscovery/katana/cmd/katana@latest or GitHub releases"

    def version_command(self) -> List[str]:
        return [self.command, "-version"]

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "katana.jsonl"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        depth = {"quick": 1, "normal": 2, "deep": 3}.get(ctx.profile, 2)
        args = [
            self.command,
            "-u", ctx.target.base_url,
            "-jsonl", "-o", str(out_file),
            "-silent",
            "-d", str(depth),
            "-timeout", "15",
            "-c", "10",
            "-ef", "png,jpg,jpeg,gif,css,woff,woff2,ttf,svg,ico,mp4,mp3,zip,pdf",
        ]
        if ctx.profile == "deep":
            args += ["-jc"]  # crawl javascript
        return args

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "katana.jsonl"
        raw = ""
        if out_file.exists():
            try:
                raw = out_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = stdout
        if not raw.strip():
            raw = stdout
        if not raw.strip():
            return ParsedResult(summary="katana crawled nothing",
                                stats={"urls": 0})
        return parse_katana_jsonl(raw)
