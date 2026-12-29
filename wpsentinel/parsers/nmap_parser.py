"""Nmap XML parser -> normalized models.

Produces open-port findings and server/technology info. ``-oX -`` output.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List

from ..models import Evidence, Finding, FindingStatus, Severity
from ..engines.base import ParsedResult
from ..models import Confidence, Endpoint, Technology

SERVICE_SOURCES = {"WordPress": "wordpress", "nginx": "nginx", "Apache": "apache",
                   "Microsoft IIS": "iis", "OpenSSH": "openssh", "MySQL": "mysql"}


def parse_nmap_xml(data: str, scan_url: str = "") -> ParsedResult:
    findings: List[Finding] = []
    techs: List[Technology] = []
    endpoints: List[Endpoint] = []
    stats: Dict[str, Any] = {"hosts": 0, "open_ports": 0}

    # ElementTree rejects comments containing "--" (nmap writes its argv there)
    import re as _re
    data = _re.sub(r"<!--.*?-->", "", data, flags=_re.S)
    data = _re.sub(r"<\?xml-stylesheet.*?\?>", "", data, flags=_re.S)

    try:
        root = ET.fromstring(data)
    except ET.ParseError as e:
        return ParsedResult(summary=f"nmap XML parse error: {e}", stats={"error": str(e)})

    for host in root.findall(".//host"):
        stats["hosts"] = stats.get("hosts", 0) + 1
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addr = host.find("address")
        ip = addr.get("addr") if addr is not None else scan_url
        hostnames = [h.get("name") for h in host.findall(".//hostname") if h.get("name")]
        for port in host.findall(".//port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            stats["open_ports"] = stats.get("open_ports", 0) + 1
            portid = port.get("portid")
            protocol = port.get("protocol")
            svc = port.find("service")
            service = svc.get("name", "unknown") if svc is not None else "unknown"
            product = svc.get("product") if svc is not None else None
            version = svc.get("version") if svc is not None else None
            target_display = hostnames[0] if hostnames else ip
            url = f"{scan_url or target_display}:{portid}"

            if product or version:
                techs.append(Technology(f"{product or service}", version=version,
                                        category="server", confidence="confirmed",
                                        source="nmap",
                                        evidence=[Evidence(type="snippet", description="nmap service",
                                                           body_snippet=f"{service} {product or ''} {version or ''}")]))
            sev = Severity.INFO
            conf = Confidence.CONFIRMED
            title = f"Open port: {portid}/{protocol} ({service})"
            desc = f"nmap reports {portid}/{protocol} ({service}"
            if product:
                desc += f" {product} {version or ''}".rstrip()
            desc += ") open on " + target_display + "."
            f = Finding(
                title=title, description=desc, severity=sev, confidence=conf,
                status=FindingStatus.VERIFIED, category="open-port",
                url=url, component=product or service, component_type="service",
                installed_version=version,
                evidence=[Evidence(type="snippet", description="nmap output",
                                   body_snippet=f"{portid}/{protocol} {service} "
                                                f"{product or ''} {version or ''}".strip())])
            if protocol in ("tcp",) and portid in ("80", "443", "8080", "8443", "8000", "8888"):
                endpoint = Endpoint(url=f"{'https' if portid in ('443','8443') else 'http'}://{target_display}:{portid}",
                                    engine="nmap", status_code=None)
                endpoints.append(endpoint)
            findings.append(f)
    return ParsedResult(findings=findings, technologies=techs, endpoints=endpoints,
                        summary=f"{stats['open_ports']} open ports on {stats['hosts']} host(s)",
                        stats=stats)
