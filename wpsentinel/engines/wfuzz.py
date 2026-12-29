"""wfuzz engine - web content / parameter fuzzing."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import List, Optional

from ..config import get_config
from ..models import Confidence, Endpoint, Evidence, Finding, Severity
from .base import BaseEngine, ParsedResult, ScanContext

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


class WfuzzEngine(BaseEngine):
    name = "wfuzz"
    display_name = "wfuzz"
    version = ">= 3.1"
    description = "Web application fuzzer (content discovery and payloads)"
    capabilities = ['fuzzing', 'content_discovery']
    command = "wfuzz"
    binary_paths = [os.path.expanduser("~/.local/bin/wfuzz")]
    requirements = ["wfuzz", "python3", "wordlist"]
    default_timeout = 600
    install_hint = "Install wfuzz: sudo apt install wfuzz  (Python)"

    def version_command(self) -> List[str]:
        return [self.command, "--version"]

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "wfuzz.json"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        wordlist = cfg.extra_wordlist or (DATA_DIR / "wordlist.txt")
        if not Path(wordlist).exists():
            return None
        args = [
            self.command,
            "-w", str(wordlist),
            "--hc", "404",
            "-t", "8",
            "--req-delay", "10",
            "-f", f"{str(out_file)},json",
            f"{ctx.target.base_url}/FUZZ",
        ]
        return args

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "wfuzz.json"
        raw = ""
        if out_file.exists():
            try:
                raw = out_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = stdout
        if not raw.strip():
            raw = stdout
        if not raw.strip():
            return ParsedResult(summary="wfuzz found nothing", stats={"results": 0})

        try:
            data = json.loads(raw)
        except Exception:
            return ParsedResult(summary="wfuzz output not parseable",
                                stats={"error": "invalid json"})

        if isinstance(data, dict):
            results = data.get("result") or []
        elif isinstance(data, list):
            results = data
        else:
            results = []
        if not isinstance(results, list):
            results = []
        base = ctx.target.base_url.rstrip("/")
        endpoints: List[Endpoint] = []
        findings: List[Finding] = []
        seen = set()
        for item in results:
            if not isinstance(item, dict):
                continue
            url = item.get("payload") or item.get("url") or ""
            if not url:
                continue
            if url in seen:
                continue
            seen.add(url)
            code = item.get("code")
            if isinstance(code, int) and code not in (200, 201, 202, 204, 301, 302, 303, 307, 308, 401, 403):
                continue
            path = url.replace(base, "") or "/"
            endpoints.append(Endpoint(
                url=url, method="GET", status_code=code,
                engine="wfuzz",
            ))
            findings.append(Finding(
                title=f"wfuzz: discovered {path}",
                description=f"Content fuzzing discovered a non-404 response at {url} "
                            f"(status {code}).",
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                status="detected",
                category="content-discovery",
                evidence=[Evidence(type="http", description="fuzzing hit",
                                   body_snippet=f"wfuzz payload: {url} -> {code}")],
            ))
        return ParsedResult(
            endpoints=endpoints,
            findings=findings,
            summary=f"wfuzz: {len(endpoints)} discovered path(s)",
            stats={"results": len(endpoints)},
        )
