"""dnsrecon engine - DNS enumeration / reconnaissance."""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from typing import List, Optional

from ..config import get_config
from ..models import Confidence, Evidence, Finding, Severity
from .base import BaseEngine, ParsedResult, ScanContext


class DnsreconEngine(BaseEngine):
    name = "dnsrecon"
    display_name = "dnsrecon"
    version = ">= 0.11"
    description = "DNS record enumeration and zone transfer discovery"
    capabilities = ['recon', 'dns_enum']
    command = "dnsrecon"
    binary_paths = [os.path.expanduser("~/.local/bin/dnsrecon")]
    requirements = ["dnsrecon", "python3"]
    default_timeout = 600
    install_hint = "Install dnsrecon: sudo apt install dnsrecon  (Python)"

    def version_command(self) -> List[str]:
        return [self.command, "--version"]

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
        out_file = Path(cfg.work_dir) / ctx.scan_id / "dnsrecon.json"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        return [
            self.command,
            "-d", ctx.target.host,
            "-t", "std",
            "-j", str(out_file),
        ]

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "dnsrecon.json"
        raw = ""
        if out_file.exists():
            try:
                raw = out_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = stdout
        if not raw.strip():
            raw = stdout
        if not raw.strip():
            return ParsedResult(summary="dnsrecon produced no output",
                                stats={"records": 0})

        try:
            data = json.loads(raw)
        except Exception:
            return ParsedResult(summary="dnsrecon output not parseable",
                                stats={"error": "invalid json"})
        if not isinstance(data, list):
            return ParsedResult(summary="dnsrecon found nothing",
                                stats={"records": 0})

        host = ctx.target.host
        findings: List[Finding] = []
        for rec in data:
            if not isinstance(rec, dict):
                continue
            rtype = rec.get("type", "")
            rname = rec.get("name", "")
            if rtype == "NS":
                target = rec.get("target", "")
                findings.append(Finding(
                    title=f"dnsrecon: NS record {target} for {rname}",
                    description=f"Authoritative nameserver {target} discovered for {rname}. "
                                "Check for zone transfer (AXFR) exposure.",
                    severity=Severity.INFO, confidence=Confidence.MEDIUM,
                    status="detected", category="recon",
                    references=["https://portswigger.net/kb/issues/00500300_zone-transfer"],
                    evidence=[Evidence(type="dns", description="NS record",
                                       body_snippet=f"NS {rname} -> {target}")],
                ))
            elif rtype == "SOA":
                mname = rec.get("mname", "")
                findings.append(Finding(
                    title=f"dnsrecon: SOA {mname} for {host}",
                    description="Zone's start of authority record disclosed.",
                    severity=Severity.INFO, confidence=Confidence.LOW,
                    status="detected", category="recon",
                    evidence=[Evidence(type="dns", description="SOA record",
                                       body_snippet=f"SOA {host} -> {mname}")],
                ))
            elif rtype == "MX":
                exchange = rec.get("exchange", "")
                findings.append(Finding(
                    title=f"dnsrecon: MX {exchange} for {host}",
                    description="Mail exchange record disclosed.",
                    severity=Severity.INFO, confidence=Confidence.LOW,
                    status="detected", category="recon",
                    evidence=[Evidence(type="dns", description="MX record",
                                       body_snippet=f"MX {host} -> {exchange}")],
                ))
        return ParsedResult(
            findings=findings,
            summary=f"dnsrecon: {len(data)} record(s), {len(findings)} finding(s)",
            stats={"records": len(data), "findings": len(findings)},
        )
