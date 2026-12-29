"""WhatWeb JSON parser -> technologies + fingerprint.

WhatWeb ``--log-json`` output is a list of target objects with a ``plugins``
dictionary::

    [{"target": "https://x", "http_status": 200,
      "plugins": {"WordPress": {"version": ["6.4.2"], "string": ["..."]}}}]
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from ..models import Evidence, Technology
from ..engines.base import ParsedResult


def parse_whatweb_json(data: str) -> ParsedResult:
    techs: List[Technology] = []
    stats: Dict[str, Any] = {"targets": 0, "plugins": 0}
    try:
        doc = json.loads(data)
    except json.JSONDecodeError:
        return ParsedResult(stats={"error": "not json"})
    if not isinstance(doc, list):
        doc = [doc]
    for target in doc:
        if not isinstance(target, dict):
            continue
        stats["targets"] = stats.get("targets", 0) + 1
        url = target.get("target") or target.get("url") or ""
        plugins = target.get("plugins") or {}
        for name, info in plugins.items():
            if not isinstance(info, dict):
                continue
            version = _first(info.get("version"))
            certainty = _first(info.get("certainty")) or "50"
            try:
                cert = int(certainty) if str(certainty).isdigit() else 50
            except (TypeError, ValueError):
                cert = 50
            strings = info.get("string")
            snippets = strings[:3] if isinstance(strings, list) else ([strings] if strings else [])
            evidence = [Evidence(type="snippet", description="whatweb detection",
                                 body_snippet=str(s[:200]) if s else "") for s in snippets]
            confidence = "confirmed" if cert >= 100 else ("high" if cert >= 80 else "medium")
            techs.append(Technology(name, version=version, category=_category(name),
                                    confidence=confidence, source="whatweb",
                                    evidence=evidence or [Evidence(type="snippet", description="whatweb detection")]))
            stats["plugins"] = stats.get("plugins", 0) + 1
    return ParsedResult(technologies=techs, stats=stats,
                        summary=f"{len(techs)} technologies detected by whatweb")


def _first(v: Any) -> str:
    if isinstance(v, list) and v:
        return str(v[0])
    if isinstance(v, str):
        return v
    if v is None:
        return None
    return str(v)


def _category(name: str) -> str:
    lower = name.lower()
    if "wordpress" in lower:
        return "cms"
    if lower in ("nginx", "apache", "microsoft-iis", "iis", "litespeed", "cloudflare"):
        return "server"
    if lower in ("php", "python", "ruby", "node.js", "asp.net", "jsp"):
        return "language"
    if lower in ("mysql", "mariadb", "postgresql"):
        return "database"
    return "technology"
