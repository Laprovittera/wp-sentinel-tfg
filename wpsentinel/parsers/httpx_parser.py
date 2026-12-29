"""httpx JSONL parser -> technologies + endpoints.

httpx output lines contain URL, status code, title, web server, and a ``tech``
array of detected technologies.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from ..models import Evidence, Finding, Severity
from ..engines.base import ParsedResult
from ..models import Confidence, Endpoint, Technology


def parse_httpx_jsonl(data: str) -> ParsedResult:
    findings: List[Finding] = []
    techs: List[Technology] = []
    endpoints: List[Endpoint] = []
    stats: Dict[str, Any] = {"hosts": 0}
    seen_tech: Dict[str, Technology] = {}

    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(e, dict):
            continue
        stats["hosts"] = stats.get("hosts", 0) + 1
        url = e.get("url") or ""
        status = e.get("status_code")
        title = e.get("title")
        webserver = e.get("webserver")
        ctype = e.get("content_type")
        ip = e.get("ip")
        cdn = e.get("cdn_name")
        tech_list = e.get("tech") or []

        endpoints.append(Endpoint(url=url, method="GET", status_code=status,
                                  title=title, content_type=ctype, engine="httpx",
                                  extra={"ip": ip, "cdn": cdn, "webserver": webserver}))
        ev = Evidence(type="snippet", description="httpx fingerprint",
                      body_snippet=f"status={status} server={webserver or ''} title={title or ''}")
        if webserver:
            key = f"server:{webserver}"
            if key not in seen_tech:
                t = Technology(webserver, category="server", confidence="confirmed",
                               source="httpx", evidence=[ev])
                seen_tech[key] = t
                techs.append(t)
        for tname in tech_list:
            key = f"tech:{tname.lower()}"
            if key not in seen_tech:
                t = Technology(tname, category="technology", confidence="confirmed",
                               source="httpx", evidence=[ev])
                seen_tech[key] = t
                techs.append(t)
    return ParsedResult(findings=findings, technologies=techs, endpoints=endpoints,
                        summary=f"{len(endpoints)} HTTP services, {len(techs)} technologies",
                        stats=stats)
