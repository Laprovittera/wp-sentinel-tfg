"""httpx engine - HTTP probing, fingerprinting and tech detection."""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

from ..config import get_config
from ..parsers.httpx_parser import parse_httpx_jsonl
from .base import BaseEngine, ParsedResult, ScanContext


class HttpxEngine(BaseEngine):
    name = "httpx"
    display_name = "httpx"
    version = ">= 1.x"
    description = "Fast HTTP/S prober with technology fingerprinting"
    capabilities = ['http_probe', 'tech_detection', 'crawling', 'content_discovery']
    # Use the ProjectDiscovery binary (httpx-toolkit on Kali or the local
    # wpsentinel install), never the Python `httpx` CLI from /usr/bin/httpx.
    command = "httpx-toolkit"
    requirements = ["httpx-toolkit"]
    binary_paths = [
        os.path.expanduser("~/.local/share/wpsentinel/bin/httpx"),
        os.path.expanduser("~/.local/bin/httpx-toolkit"),
        "/usr/bin/httpx-toolkit",
    ]
    default_timeout = 300
    install_hint = "Install httpx: go install github.com/projectdiscovery/httpx/cmd/httpx@latest or GitHub releases"

    def version_command(self) -> List[str]:
        return [self.command, "-version"]

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "httpx.jsonl"
        target_file = Path(cfg.work_dir) / ctx.scan_id / "httpx-targets.txt"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        target_file.write_text(ctx.target.base_url + "\n", encoding="utf-8")
        args = [
            self.command,
            "-l", str(target_file),
            "-json", "-o", str(out_file),
            "-silent",
            "-status-code",
            "-title",
            "-tech-detect",
            "-web-server",
            "-content-type",
            "-follow-redirects",
            "-timeout", str(cfg.http_timeout),
        ]
        return args

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "httpx.jsonl"
        raw = ""
        if out_file.exists():
            try:
                raw = out_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = stdout
        if not raw.strip():
            raw = stdout
        if not raw.strip():
            return ParsedResult(summary="httpx produced no output",
                                stats={"hosts": 0})
        return parse_httpx_jsonl(raw)
