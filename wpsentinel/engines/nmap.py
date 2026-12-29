"""Nmap engine - port/service discovery."""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

from ..config import get_config
from ..parsers.nmap_parser import parse_nmap_xml
from .base import BaseEngine, ParsedResult, ScanContext


class NmapEngine(BaseEngine):
    name = "nmap"
    display_name = "Nmap"
    version = ">= 7.x"
    description = "Network discovery and port/service enumeration"
    capabilities = ['port_scan', 'recon', 'tech_detection']
    command = "nmap"
    binary_paths = [os.path.expanduser("~/.local/bin/nmap")]
    requirements = ["nmap"]
    default_timeout = 600
    install_hint = "Install nmap: sudo apt install nmap"

    def version_command(self) -> List[str]:
        return [self.command, "--version"]

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "nmap.xml"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        if ctx.profile == "quick":
            ports = "80,443,8080,8443"
        elif ctx.profile == "normal":
            ports = "21,22,25,53,80,110,143,443,445,993,995,1433,3306,5432,6379,8080,8443,8888,9200,27017"
        else:
            ports = "1-1024,3306,5432,6379,8080,8443,8888,9200,27017,11211"
        target_port = ctx.target.port or (443 if ctx.target.scheme == "https" else 80)
        covered = False
        for item in ports.split(","):
            lo, _, hi = item.partition("-")
            if hi:
                covered = covered or (int(lo) <= target_port <= int(hi))
            else:
                covered = covered or (target_port == int(item))
        if not covered:
            ports = f"{ports},{target_port}"
        host = ctx.target.host if ctx.target.is_ip else ctx.target.host
        args = [
            self.command, "-Pn", "-sV",
            "-p", ports,
            "--open",
            "--host-timeout", "300s",
            "-oX", str(out_file),
            host,
        ]
        return args

    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        cfg = get_config()
        out_file = Path(cfg.work_dir) / ctx.scan_id / "nmap.xml"
        raw = ""
        if out_file.exists():
            try:
                raw = out_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = stdout
        if "<nmaprun" not in raw and "<host" not in raw:
            raw = stdout
        if "<nmaprun" not in raw and "<host" not in raw:
            return ParsedResult(summary="nmap output not parseable", stats={"error": "no xml"})
        return parse_nmap_xml(raw, ctx.target.host)
