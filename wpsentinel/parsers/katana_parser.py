"""Katana JSONL parser -> endpoints.

Katana emits one JSON object per crawled request/response. We store every
unique URL as an endpoint and surface interesting parameters.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

from ..models import Endpoint
from ..engines.base import ParsedResult


def parse_katana_jsonl(data: str) -> ParsedResult:
    endpoints: List[Endpoint] = []
    stats: Dict[str, Any] = {"urls": 0}
    seen: Dict[str, bool] = {}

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
        url = _extract_url(e)
        if not url:
            continue
        stats["urls"] = stats.get("urls", 0) + 1
        method = _extract_method(e)
        status = _extract_status(e)
        ctype = _extract_content_type(e)
        if url in seen:
            continue
        seen[url] = True
        params = _parameters(url)
        endpoints.append(Endpoint(url=url, method=method or "GET", status_code=status,
                                  content_type=ctype, parameters=params, engine="katana"))
    return ParsedResult(endpoints=endpoints, stats=stats,
                        summary=f"{len(endpoints)} URLs crawled by katana")


def _extract_url(e: Dict[str, Any]) -> str:
    if "request" in e and isinstance(e["request"], dict):
        return e["request"].get("endpoint") or e["request"].get("url") or ""
    return e.get("url") or e.get("endpoint") or ""


def _extract_method(e: Dict[str, Any]) -> str:
    if "request" in e and isinstance(e["request"], dict):
        m = e["request"].get("method")
        if m:
            return m
    return e.get("method")


def _extract_status(e: Dict[str, Any]) -> int:
    r = e.get("response")
    if isinstance(r, dict):
        try:
            return int(r.get("status_code") or r.get("status") or 0) or None
        except (TypeError, ValueError):
            return None
    try:
        return int(e.get("status_code") or 0) or None
    except (TypeError, ValueError):
        return None


def _extract_content_type(e: Dict[str, Any]) -> str:
    r = e.get("response")
    if isinstance(r, dict):
        return r.get("headers", {}).get("content-type", "") if isinstance(r.get("headers"), dict) else ""
    return ""


def _parameters(url: str) -> List[str]:
    q = urlparse(url).query
    if not q:
        return []
    return list(parse_qs(q).keys())
