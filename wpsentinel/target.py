"""Target validation and normalization.

Targets may be hostnames, IPs or URLs. Authorization defaults to false and is
carried into the scan context so active probes can be gated centrally. Target
normalization itself performs no network requests.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import urlparse

from .models import now

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}$"
)

_SUSPICIOUS_HOSTS = {
    "localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost",
    "ip6-loopback",
}


class TargetError(ValueError):
    pass


@dataclass
class Target:
    raw: str
    scheme: str = "https"  # assumed scheme used by HTTP engines
    host: str = ""
    port: Optional[int] = None
    ip: Optional[str] = None
    is_ip: bool = False
    is_wordpress: Optional[bool] = None
    fingerprint: dict = field(default_factory=dict)
    dns_ok: Optional[bool] = None
    dns_ips: List[str] = field(default_factory=list)
    reachable: Optional[bool] = None
    base_url: str = ""
    authorized: bool = False
    extra: dict = field(default_factory=dict)
    created_at: float = field(default_factory=now)

    @property
    def display(self) -> str:
        return self.host

    def normalize(self) -> "Target":
        raw = self.raw.strip().rstrip("/")
        if not raw:
            raise TargetError("Empty target")
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        scheme = (parsed.scheme or "https").lower()
        if scheme not in ("http", "https"):
            raise TargetError(f"Unsupported scheme: {scheme}")
        host = parsed.hostname or raw.split("/")[0]
        host = host.strip("[]")
        if not host:
            raise TargetError(f"Could not extract host from {raw!r}")
        self.scheme = scheme
        self.host = host
        self.port = parsed.port
        self.is_ip = _is_ip(host)
        if self.is_ip:
            self.ip = host
        self.base_url = f"{scheme}://{host}"
        if self.port:
            self.base_url += f":{self.port}"
        self.validate()
        return self

    def validate(self) -> None:
        """Raise TargetError for malformed / clearly non-target hosts."""
        if not self.host:
            raise TargetError("Missing host")
        if self.is_ip:
            try:
                ipaddress.ip_address(self.host)
            except ValueError:
                raise TargetError(f"Invalid IP address: {self.host}")
        else:
            if self.host.lower() in _SUSPICIOUS_HOSTS:
                raise TargetError(f"Target {self.host!r} is not a scan target")
            if not _HOST_RE.match(self.host):
                raise TargetError(f"Invalid hostname: {self.host}")

    def is_private(self) -> bool:
        if not self.is_ip:
            return False
        try:
            ip = ipaddress.ip_address(self.host)
        except ValueError:
            return False
        return (
            ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_multicast or ip.is_reserved or ip.is_unspecified
        )

    def to_dict(self) -> dict:
        return {
            "raw": self.raw,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "ip": self.ip,
            "is_ip": self.is_ip,
            "is_wordpress": self.is_wordpress,
            "fingerprint": self.fingerprint,
            "dns_ok": self.dns_ok,
            "dns_ips": self.dns_ips,
            "reachable": self.reachable,
            "base_url": self.base_url,
            "authorized": self.authorized,
            "created_at": self.created_at,
        }


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def build_target(raw: str, authorized: bool = False, assume_scheme: Optional[str] = None) -> Target:
    if assume_scheme and "://" not in raw:
        raw = f"{assume_scheme}://{raw}"
    t = Target(raw=raw, authorized=authorized)
    return t.normalize()
