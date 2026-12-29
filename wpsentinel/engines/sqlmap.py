"""SQLMap engine - SQL injection scanner (driven by parameter inventory).

Only launched when endpoints with interesting parameters exist, so it is
never fired indiscriminately.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

from ..config import get_config
from ..parsers.sqlmap_parser import parse_sqlmap_output
from .base import BaseEngine, ParsedResult, ScanContext


class SqlmapEngine(BaseEngine):
    name = "sqlmap"
    display_name = "SQLMap"
    version = ">= 1.x"
    description = "Automatic SQL injection and database takeover tool"
    capabilities = ['sqli', 'params_testing', 'api_testing']
    command = "sqlmap"
    binary_paths = [os.path.expanduser("~/.local/bin/sqlmap")]
    requirements = ["sqlmap", "python"]
    default_timeout = 600
    install_hint = "Install sqlmap: sudo apt install sqlmap  or  pip install sqlmap"

    def version_command(self) -> List[str]:
        return [self.command, "--version"]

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
        out_dir = Path(cfg.work_dir) / ctx.scan_id / "sqlmap"
        out_dir.mkdir(parents=True, exist_ok=True)
        args = [
            self.command,
            "-u", url,
            "--batch",
            "--threads", "3",
            "--timeout", str(cfg.http_timeout + 5),
            "--retries", "1",
            "--output-dir", str(out_dir),
            "--flush-session",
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
        return out[:1]

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        session = Path(get_config().work_dir) / ctx.scan_id / "sqlmap"
        return parse_sqlmap_output(stdout, session)
