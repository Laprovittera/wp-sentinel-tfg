"""ffuf JSON parser -> discovered endpoints.

ffuf -o output.json (formats) reports every candidate URL with its HTTP
status. Only positive status codes are kept; duplicates are dropped.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from ..models import Endpoint
from ..engines.base import ParsedResult

OK_STATUSES = {200, 201, 202, 204, 301, 302, 303, 307, 308, 401, 403}


def parse_ffuf_json(data: str, base_url: str = "") -> ParsedResult:
    endpoints: List[Endpoint] = []
    stats: Dict[str, Any] = {"results": 0, "kept": 0}
    try:
        doc = json.loads(data)
    except json.JSONDecodeError:
        return ParsedResult(stats={"error": "not json"})

    results = doc.get("results") if isinstance(doc, dict) else doc
    if not isinstance(results, list):
        return ParsedResult(stats={"error": "unexpected ffuf output"})
    stats["results"] = len(results)
    seen: Dict[str, bool] = {}
    for r in results:
        if not isinstance(r, dict):
            continue
        status = r.get("status")
        if status not in OK_STATUSES:
            continue
        url = r.get("url")
        if not url:
            continue
        if url in seen:
            continue
        seen[url] = True
        stats["kept"] = stats.get("kept", 0) + 1
        params = _query_params(url)
        endpoints.append(Endpoint(url=url, method="GET", status_code=status,
                                  content_type=r.get("content_type"),
                                  parameters=params,
                                  engine="ffuf",
                                  extra={"content_length": r.get("content_length"),
                                         "redirectlocation": r.get("redirectlocation")}))
    return ParsedResult(endpoints=endpoints, stats=stats,
                        summary=f"{len(endpoints)} URLs discovered by ffuf")


def _query_params(url: str) -> List[str]:
    from urllib.parse import parse_qs, urlparse
    q = urlparse(url).query
    return list(parse_qs(q).keys()) if q else []
