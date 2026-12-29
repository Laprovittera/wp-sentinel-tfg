"""Nuclei JSONL parser -> normalized models.

Each line is a template match::

    {"template-id": "...", "info": {"name": "...", "severity": "high",
     "description": "...", "classification": {"cve-id": [...], "cwe-id": [...]}},
     "matched-at": "https://...", "matcher-status": true, ...}

Version-based matches keep the ``suspected`` status; matches that include
``extract`` / ``curl-command`` proof are treated as confirmed by Nuclei
template but are still marked ``suspected`` unless verified by our
verification step (status lives in the pipeline, see core/correlation.py).
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from ..models import Evidence, Finding, FindingStatus, Severity
from ..engines.base import ParsedResult
from ..models import Confidence

SEVERITY_MAP = {
    "info": Severity.INFO, "informational": Severity.INFO, "low": Severity.LOW,
    "medium": Severity.MEDIUM, "high": Severity.HIGH, "critical": Severity.CRITICAL,
    "unknown": Severity.INFO,
}


def _normalize_cves(values: Any) -> List[str]:
    out: List[str] = []
    for value in values or []:
        cve = str(value or "").strip().upper()
        if cve and cve not in out:
            out.append(cve)
    return out


def parse_nuclei_jsonl(data: str, scan_url: str = "") -> ParsedResult:
    findings: List[Finding] = []
    stats: Dict[str, int] = {"templates": 0, "matches": 0}
    seen: Dict[str, str] = {}
    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            m = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(m, dict):
            continue
        stats["templates"] = stats.get("templates", 0) + 1
        if m.get("matcher-status") is False:
            continue
        stats["matches"] = stats.get("matches", 0) + 1
        f = _match(m, scan_url)
        if f is None:
            continue
        key = (f.title, f.url or "")
        if key in seen:
            f.id = seen[key]
        else:
            seen[key] = f.id
        findings.append(f)
    return ParsedResult(findings=findings, stats=stats,
                        summary=f"{stats['matches']} nuclei matches")


def _match(m: Dict[str, Any], scan_url: str) -> Finding:
    info = m.get("info") or {}
    name = info.get("name") or m.get("template-id") or "Nuclei match"
    sev = SEVERITY_MAP.get(str(info.get("severity", "info")).lower(), Severity.INFO)
    matched_at = m.get("matched-at") or m.get("host") or scan_url
    classification = info.get("classification") or {}
    cves = _normalize_cves(classification.get("cve-id") or [])
    cwes = list(classification.get("cwe-id") or [])
    if not cves:
        raw = info.get("cve") or ""
        if raw:
            cves = _normalize_cves([raw])
    tags = info.get("tags") or ""
    reference = info.get("reference") or ""
    description = info.get("description") or ""
    refs = []
    if isinstance(reference, str):
        refs = [x.strip() for x in reference.split(",") if x.strip()]
    for c in cves:
        refs.append(f"https://nvd.nist.gov/vuln/detail/{c}")
    if isinstance(tags, str) and tags:
        pass

    evidence = [Evidence(type="snippet", description="nuclei template match",
                         body_snippet=f"template: {m.get('template-id')} | matched: {matched_at}")]
    if m.get("extract"):
        evidence.append(Evidence(type="body", description="extracted data",
                                 body_snippet=str(m.get("extract"))[:500]))
    if m.get("curl-command"):
        evidence.append(Evidence(type="http", description="curl proof",
                                 raw=m.get("curl-command")))

    confidence = Confidence.CONFIRMED if (m.get("curl-command") or m.get("extract")) \
        else Confidence.HIGH
    status = FindingStatus.VERIFIED if m.get("curl-command") else FindingStatus.SUSPECTED

    return Finding(
        title=name, description=description or f"Nuclei template {m.get('template-id')} matched.",
        severity=sev, confidence=confidence, status=status, category="nuclei",
        cwe=cwes, cve=cves, url=matched_at, references=refs,
        evidence=evidence, extra={"template_id": m.get("template-id"), "tags": tags,
                                  "matcher_status": m.get("matcher-status"),
                                  "type": m.get("type")},
    )
