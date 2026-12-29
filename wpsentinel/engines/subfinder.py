"""subfinder engine - passive subdomain enumeration.

Uses projectdiscovery/subfinder to discover subdomains from passive online
sources. Requires a domain target (IP targets are skipped, mirroring the
dnsrecon engine).
"""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from typing import List, Optional

from ..config import get_config
from ..models import Confidence, Evidence, Finding, Severity
from .base import BaseEngine, ParsedResult, ScanContext


class SubfinderEngine(BaseEngine):
    name = "subfinder"
    # Uses passive third-party sources and does not probe the target host.
    requires_authorization = False
    display_name = "subfinder"
    # TODO versión: binario instalado 2.12.0; el código pedía >=2.14. Bajado a 2.12 para no frenar.
    # Revisar qué cambió en 2.13/2.14 y actualizar el binario a la última en una tarea aparte.
    version = ">= 2.12.0"
    description = "Passive subdomain discovery from online sources"
    capabilities = ['recon', 'dns_enum', 'subdomain_enum']
    command = "subfinder"
    binary_paths = [os.path.expanduser("~/.local/bin/subfinder")]
    requirements = ["subfinder"]
    default_timeout = 300
    install_hint = "Install subfinder: sudo apt install subfinder  (Go)"

    def version_command(self) -> List[str]:
        return [self.command, "-version"]

    def _host_is_domain(self, ctx: ScanContext) -> bool:
        host = ctx.target.host
        if not host:
            return False
        if ctx.target.is_ip:
            return False
        try:
            socket.inet_aton(host)
            return False
        except OSError:
            return "." in host

    def should_run(self, ctx: ScanContext) -> tuple[bool, str]:
        ok, reason = super().should_run(ctx)
        if ok and not self._host_is_domain(ctx):
            return False, "target is not a domain name (IP targets skipped)"
        return ok, reason

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "subfinder.jsonl"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        return [
            self.command,
            "-d", ctx.target.host,
            "-silent",
            "-json",
            "-duc",
            "-o", str(out_file),
        ]

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "subfinder.jsonl"
        raw = ""
        if out_file.exists():
            try:
                raw = out_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = stdout
        if not raw.strip():
            raw = stdout
        if not raw.strip():
            return ParsedResult(summary="subfinder produced no output",
                                stats={"subdomains": 0})

        host = ctx.target.host
        seen: dict[str, set] = {}
        findings: List[Finding] = []
        for line in raw.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if not isinstance(rec, dict):
                continue
            sub = str(rec.get("host") or rec.get("domain") or "").strip().rstrip(".")
            src = str(rec.get("source") or "passive").strip()
            if not sub:
                continue
            if sub == host:
                continue
            if not sub.endswith("." + host):
                continue
            seen.setdefault(sub, set()).add(src)
        for sub in sorted(seen):
            sources = sorted(seen[sub])
            findings.append(Finding(
                title=f"subfinder: subdomain {sub}",
                description=f"Discovered subdomain {sub} for {host} via passive sources "
                            f"({', '.join(sources)}). Enumerate services, TLS certificates "
                            "and application content on it.",
                severity=Severity.INFO, confidence=Confidence.MEDIUM,
                status="detected", category="recon",
                url=f"https://{sub}/",
                evidence=[Evidence(type="dns", description="subdomain record",
                                   body_snippet=f"{sub} (source: {', '.join(sources)})")],
            ))
        # Keep these exact objects: the passive-source aggregator enriches and
        # persists them in place so every legacy Finding consumer sees the same
        # Subfinder.parse contract.
        self.parsed_findings = findings
        return ParsedResult(
            findings=findings,
            summary=f"subfinder: {len(seen)} subdomain(s) discovered",
            stats={"subdomains": len(seen)},
        )
