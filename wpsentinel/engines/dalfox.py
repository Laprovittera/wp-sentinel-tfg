"""Dalfox engine - XSS scanner (driven by parameter inventory)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

from ..config import get_config
from ..parsers.dalfox_parser import parse_dalfox_json
from .base import BaseEngine, ParsedResult, ScanContext


class DalfoxEngine(BaseEngine):
    name = "dalfox"
    display_name = "Dalfox"
    version = ">= 3.x"
    description = "Parameter-based XSS scanner"
    capabilities = ['xss', 'params_testing']
    command = "dalfox"
    binary_paths = [os.path.expanduser("~/.local/bin/dalfox")]
    requirements = ["dalfox"]
    default_timeout = 600
    install_hint = "Install dalfox: go install github.com/hahwul/dalfox/v2@latest or GitHub releases"

    def version_command(self) -> List[str]:
        return [self.command, "version"]

    def should_run(self, ctx: ScanContext) -> tuple:
        targets = self._params_targets(ctx)
        if not targets:
            return False, "no endpoints with parameters discovered"
        return super().should_run(ctx)

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        cfg = get_config()
        targets = self._params_targets(ctx)
        if not targets:
            return None
        url = targets[0]
        out_file = Path(cfg.work_dir) / ctx.scan_id / "dalfox.json"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        args = [
            self.command, "url", url,
            "--format", "json",
            "-o", str(out_file),
            "--timeout", str(cfg.http_timeout),
            "--workers", "5",
            "--silence",
        ]
        return args

    def _params_targets(self, ctx: ScanContext) -> List[str]:
        out = []
        try:
            rows = ctx.db.list_endpoints(ctx.scan_id)
        except Exception:
            return out
        for e in rows:
            params = e.get("parameters") or []
            if params:
                out.append(e["url"])
        return out[:3]

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "dalfox.json"
        raw = ""
        if out_file.exists():
            try:
                raw = out_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = stdout
        if not raw.strip():
            raw = stdout
        if not raw.strip():
            return ParsedResult(summary="dalfox found nothing", stats={"results": 0})
        return parse_dalfox_json(raw)
