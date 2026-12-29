"""Dalfox JSON parser -> XSS findings.

dalfox ``--format json`` emits::

    {"results": [{"url": "...", "method": "GET", "param": "q", "payload": "...",
                  "data": "Reflected XSS", "cwe": "CWE-79", "confidence": "certain",
                  "message": "..."}]}
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from ..models import Evidence, Finding, FindingStatus, Severity
from ..engines.base import ParsedResult
from ..models import Confidence


def parse_dalfox_json(data: str) -> ParsedResult:
    findings: List[Finding] = []
    stats: Dict[str, Any] = {"results": 0}
    try:
        doc = json.loads(data)
    except json.JSONDecodeError:
        return ParsedResult(stats={"error": "not json"})

    if isinstance(doc, dict):
        results = doc.get("results") or doc.get("output") or []
        code = doc.get("code")
        if code == 0 or (isinstance(code, dict) and code.get("code") == 0):
            pass
    elif isinstance(doc, list):
        results = doc
    else:
        return ParsedResult(stats={"error": "unexpected shape"})

    if not isinstance(results, list):
        return ParsedResult(stats={"error": "no results list"})
    stats["results"] = len(results)
    for r in results:
        if not isinstance(r, dict):
            continue
        param = r.get("param")
        url = r.get("url")
        if not url:
            continue
        payload = r.get("payload")
        data = r.get("data") or r.get("message") or "Reflected XSS"
        cwe = [r["cwe"]] if r.get("cwe") else ["CWE-79"]
        confidence = Confidence.from_value(r.get("confidence", "certain"))
        findings.append(Finding(
            title=f"XSS detected in parameter '{param or 'unknown'}'",
            description=f"Dalfox confirmed a cross-site scripting issue at {url} "
                        f"({data}).", severity=Severity.HIGH, confidence=Confidence.CONFIRMED,
            status=FindingStatus.VERIFIED, category="xss", cwe=cwe, url=url,
            method=r.get("method") or "GET", parameter=param, component="Web Application",
            component_type="webapp",
            evidence=[Evidence(type="http", description="xss payload + PoC",
                               body_snippet=f"param={param} payload={str(payload)[:300]}",
                               raw={"payload": payload, "data": data, "poc": r.get("poc"),
                                    "cwe": r.get("cwe"), "message": r.get("message")}),
                      Evidence(type="body", description="dalfox proof", body_snippet=str(payload)[:400])]))
    return ParsedResult(findings=findings, stats=stats,
                        summary=f"{len(findings)} XSS finding(s) from dalfox")
