"""SSTIMap engine - server-side template injection detection."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import List, Optional

from ..config import get_config
from ..models import Confidence, Evidence, Finding, Severity
from .base import BaseEngine, ParsedResult, ScanContext


class SstimapEngine(BaseEngine):
    name = "sstimap"
    display_name = "SSTIMap"
    version = ">= 1.6"
    description = "Automated server-side template injection detection and exploitation"
    capabilities = ['ssti', 'params_testing']
    command = "sstimap"
    binary_paths = [os.path.expanduser("~/.local/bin/sstimap")]
    requirements = ["sstimap", "python3"]
    default_timeout = 900
    install_hint = "Install SSTIMap: pipx install sstimap  (Python 3)"

    def version_command(self) -> List[str]:
        return [self.command, "--version"]

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "sstimap.txt"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        args = [
            self.command,
            "-u", ctx.target.base_url,
        ]
        if ctx.profile == "deep":
            args += ["--os-cmd", "id"]  # attempt command execution on deep
        return args

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "sstimap.txt"
        raw = ""
        if out_file.exists():
            try:
                raw = out_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = stdout
        if not raw.strip():
            raw = stdout
        if not raw.strip():
            return ParsedResult(summary="sstimap produced no output",
                                stats={"vulnerable": False})

        text = "\n".join(l for l in raw.splitlines() if not l.startswith("\x1b"))
        text = re.sub(r"\x1b\[[0-9;]*m", "", text)

        confirmed = False
        engines = set()
        payloads = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            if re.search(r"confirmed|vulnerable|is vulnerable", line, re.I):
                confirmed = True
            m = re.search(r"\b(Jinja2|Twig|Freemarker|Velocity|Smarty|ERB|Mako|"
                          r"Jade|Pug|Thymeleaf|Chevron|Nunjucks)\b", line, re.I)
            if m:
                engines.add(m.group(1))
            if "payload" in line.lower() and "{{" in line or line.startswith("{{"):
                payloads.append(line[:200])

        findings: List[Finding] = []
        if confirmed or engines:
            desc = (f"SSTIMap confirmed server-side template injection on "
                    f"{ctx.target.base_url}. Template engine(s): "
                    f"{', '.join(sorted(engines)) or 'unknown'}.")
            if payloads:
                desc += " Sample payload(s): " + " ; ".join(payloads[:3])
            findings.append(Finding(
                title=f"SSTIMap: server-side template injection on {ctx.target.base_url}",
                description=desc,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                status="detected",
                category="ssti",
                references=["https://portswigger.net/web-security/server-side-template-injection"],
                evidence=[Evidence(type="snippet", description="SSTIMap confirmation",
                                   body_snippet="\n".join(payloads[:5]) or text[:500])],
            ))
        return ParsedResult(
            findings=findings,
            summary=(f"sstimap: SSTI CONFIRMED ({', '.join(sorted(engines))})"
                     if confirmed or engines else "sstimap: no template injection found"),
            stats={"vulnerable": bool(confirmed or engines), "engines": sorted(engines)},
        )
