"""ffuf engine - content / directory discovery."""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

from ..config import get_config
from ..parsers.ffuf_parser import parse_ffuf_json
from .base import BaseEngine, ParsedResult, ScanContext

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


class FfufEngine(BaseEngine):
    name = "ffuf"
    display_name = "ffuf"
    version = ">= 2.x"
    description = "Fast web fuzzer for content discovery"
    capabilities = ['content_discovery', 'fuzzing', 'params_testing']
    command = "ffuf"
    binary_paths = [os.path.expanduser("~/.local/bin/ffuf")]
    requirements = ["ffuf", "wordlist"]
    default_timeout = 600
    install_hint = "Install ffuf: go install github.com/ffuf/ffuf/v2@latest or GitHub releases"

    def version_command(self) -> List[str]:
        return [self.command, "-V"]

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "ffuf.json"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        wordlist = cfg.extra_wordlist or (DATA_DIR / "wordlist.txt")
        if not Path(wordlist).exists():
            return None
        mode = {"quick": 8, "normal": 12, "deep": 20}.get(ctx.profile, 12)
        args = [
            self.command,
            "-u", f"{ctx.target.base_url}/FUZZ",
            "-w", f"{str(wordlist)}:FUZZ",
            "-o", str(out_file),
            "-of", "json",
            "-mc", "200,201,202,204,301,302,303,307,308,401,403",
            "-t", str(mode),
            "-timeout", "10",
            "-s",
            "-recursion",
            "-recursion-depth", "1",
        ]
        return args

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "ffuf.json"
        raw = ""
        if out_file.exists():
            try:
                raw = out_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = stdout
        if not raw.strip():
            return ParsedResult(summary="ffuf found nothing",
                                stats={"results": 0})
        return parse_ffuf_json(raw, ctx.target.base_url)
