"""Nikto engine - web server and content misconfiguration scanner."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import List, Optional

from ..config import get_config
from ..models import Confidence, Evidence, Severity
from .base import BaseEngine, ParsedResult, ScanContext

_INFO_PATTERNS = re.compile(
    r"no cgi directories found|host\(s\) tested|scan terminated|multiple ips found|"
    r"platform:|ssl info|uncommon header", re.I)
_LOW_PATTERNS = re.compile(
    r"server may leak inodes via etags|x-powered-by|access-control-allow-origin",
    re.I)
_SEV_GUESS = [
    (re.compile(r"backup|\.bak|old copy|config file|\.zip|\.sql", re.I), "medium"),
    (re.compile(r"indexing|directory browsing|osvdb-3268|osvdb-3233", re.I), "low"),
    (re.compile(r"cgi|executable|shell|php|asp|upload", re.I), "high"),
    (re.compile(r"allow.*methods|http methods|put method|trace|delete", re.I), "info"),
]


def _severity(line: str) -> str:
    if _INFO_PATTERNS.search(line):
        return "info"
    if _LOW_PATTERNS.search(line):
        return "low"
    for rx, sev in _SEV_GUESS:
        if rx.search(line):
            return sev
    return "info"


class NiktoEngine(BaseEngine):
    name = "nikto"
    display_name = "Nikto"
    version = ">= 2.5"
    description = "Web server and content misconfiguration scanner"
    capabilities = ['content_discovery', 'config_backup', 'exposure',
                    'security_headers', 'vuln_detection']
    command = "nikto"
    binary_paths = [os.path.expanduser("~/.local/bin/nikto")]
    requirements = ["nikto", "perl"]
    default_timeout = 900
    install_hint = "Install nikto: sudo apt install nikto  (Perl)"

    def version_command(self) -> List[str]:
        return [self.command, "-Version"]

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "nikto.txt"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        args = [
            self.command,
            "-h", ctx.target.base_url,
            "-Format", "txt",
            "-output", str(out_file),
            "-nointeractive",
            "-timeout", "10",
        ]
        if ctx.profile == "deep":
            args += ["-maxtime", "600s"]
        return args

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "nikto.txt"
        raw = ""
        if out_file.exists():
            try:
                raw = out_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = stdout
        if not raw.strip():
            raw = stdout
        if not raw.strip():
            return ParsedResult(summary="nikto produced no output")

        from ..models import Finding
        findings: List[Finding] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line.startswith("+"):
                continue
            body = line[1:].strip()
            if not body or body.startswith("Target "):
                continue
            if re.match(r"^(Server|Start Time|End Time|Target IP|Target Hostname|Target Port):", body):
                continue
            if re.search(r"^\d+ .* requests?:", body):
                continue
            osvdb = ""
            m = re.match(r"OSVDB-(\d+):\s*(.*)", body)
            if m:
                osvdb = m.group(1)
                body = m.group(2)
            sev = _severity(body)
            refs = [f"https://vulners.com/osvdb/OSVDB-{osvdb}"] if osvdb else []
            if osvdb:
                cat = "known-vulnerabilities"
            elif re.search(r"backup|\.bak|config|\.sql|\.zip", body, re.I):
                cat = "config_backup"
            elif re.search(r"indexing|directory|interesting", body, re.I):
                cat = "exposure"
            else:
                cat = "server-misconfiguration"
            findings.append(Finding(
                title=f"nikto: {body[:100]}",
                description=body,
                severity=Severity.from_value(sev),
                confidence=Confidence.MEDIUM if osvdb else Confidence.LOW,
                status="detected",
                category=cat,
                references=refs,
                evidence=[Evidence(
                    type="snippet",
                    description="nikto finding line",
                    body_snippet=line[:500],
                )],
            ))
        return ParsedResult(
            findings=findings,
            summary=f"nikto: {len(findings)} finding(s)",
            stats={"findings": len(findings)},
        )
