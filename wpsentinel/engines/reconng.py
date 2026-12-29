"""recon-ng engine - open-source intelligence / recon framework."""

from __future__ import annotations

import os
import re
import socket
from pathlib import Path
from typing import List, Optional

from ..config import get_config
from ..models import Confidence, Evidence, Finding, Severity
from .base import BaseEngine, ParsedResult, ScanContext


class ReconngEngine(BaseEngine):
    name = "recon-ng"
    display_name = "recon-ng"
    version = ">= 5.x"
    description = "Web reconnaissance framework (subdomains, hosts, records)"
    capabilities = ['recon', 'dns_enum']
    command = "recon-ng"
    binary_paths = [os.path.expanduser("~/.local/bin/recon-ng")]
    requirements = ["recon-ng", "python3"]
    default_timeout = 600
    install_hint = "Install recon-ng: sudo apt install recon-ng  (Python)"

    def version_command(self) -> List[str]:
        return [self.command, "--version"]

    def _host_is_domain(self, ctx: ScanContext) -> bool:
        host = ctx.target.host
        if not host or ctx.target.is_ip:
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
        work = Path(cfg.work_dir) / ctx.scan_id
        work.mkdir(parents=True, exist_ok=True)
        script = work / "recon-ng.rc"
        script.write_text(
            f"workspaces add {ctx.scan_id[:8]}\n"
            f"add domains {ctx.target.host}\n"
            f"use recon/domains-hosts/brute_hosts\n"
            f"set source {ctx.target.host}\n"
            f"run\n"
            f"show hosts\n"
            f"exit\n"
        )
        return [self.command, "-r", str(script)]

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        if not stdout.strip():
            return ParsedResult(summary="recon-ng produced no output",
                                stats={"hosts": 0})
        text = re.sub(r"\x1b\[[0-9;]*m", "", stdout)
        host_re = re.compile(r"^\s*(\S+)\s+\d+\s+(\S+)\s+\S+\s*$")
        findings: List[Finding] = []
        seen = set()
        rows = []
        in_hosts = False
        for line in text.splitlines():
            if "====" in line or "Host" in line and "IP Address" in line:
                in_hosts = True
                continue
            if in_hosts:
                m = host_re.match(line)
                if m and m.group(1) != "Host":
                    rows.append((m.group(1), m.group(2)))
        for host, ip in rows:
            if host in seen or not host or "=" in host:
                continue
            seen.add(host)
            if host in (ctx.target.host, "*"):
                continue
            findings.append(Finding(
                title=f"recon-ng: discovered host {host} ({ip})",
                description=f"recon-ng resolved related host {host} at {ip} for "
                            f"{ctx.target.host}.",
                severity=Severity.INFO, confidence=Confidence.MEDIUM,
                status="detected", category="recon",
                evidence=[Evidence(type="recon", description="related host",
                                   body_snippet=f"{host} -> {ip}")],
            ))
        return ParsedResult(
            findings=findings,
            summary=f"recon-ng: {len(findings)} related host(s)",
            stats={"hosts": len(findings)},
        )
