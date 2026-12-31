"""Risk scoring engine.

Produces a composite risk score per finding and for the whole scan. The
scoring considers more than CVSS:

- inherent severity (info..critical)
- CVSS base score when present
- exploitability (is there a known exploit, an easily triggerable condition)
- confidence / verification status
- internet exposure of the affected component
- whether authentication is required
- whether a fixed version exists (and is installed)
- amount and quality of evidence

The result is a normalized 0..10 score plus a label, and a scan-level risk
summary.
"""

from __future__ import annotations

from typing import Any, Dict, List

from ..models import Severity
from .priority import effective_cvss

SEVERITY_WEIGHT = {"info": 1.0, "low": 2.5, "medium": 5.0, "high": 7.5, "critical": 9.5}
CONFIDENCE_WEIGHT = {"low": 0.6, "medium": 0.8, "high": 1.0, "confirmed": 1.0}
STATUS_WEIGHT = {"detected": 0.5, "suspected": 0.8, "likely": 0.9,
                 "verified": 1.0, "exploitable": 1.0, "confirmed": 1.0}


def score_finding(f: dict) -> Dict[str, Any]:
    sev = Severity.from_value(f.get("severity", "info"))
    cvss = effective_cvss(f)
    cvss_weight = 0.0
    if isinstance(cvss, (int, float)) and cvss > 0:
        cvss_weight = min(cvss / 10.0, 1.0)

    base = SEVERITY_WEIGHT[sev.value]
    conf = CONFIDENCE_WEIGHT.get(str(f.get("confidence", "low")), 0.6)
    status = STATUS_WEIGHT.get(str(f.get("status", "detected")), 0.5)

    score = base * (0.45 + 0.35 * conf + 0.20 * status)

    # CVSS override/pressure (blend 20%)
    if cvss_weight > 0:
        score = score * 0.8 + cvss_weight * 9.5 * 0.2

    # exploitability hints from category/title
    category = str(f.get("category", "")).lower()
    title = str(f.get("title", "")).lower()
    exploit_hints = ("rce", "remote code execution", "sql injection", "sqlmap",
                     "arbitrary file", "unauthenticated", "wpremote", "auth bypass",
                     "local file inclusion", "lfi", "code execution", "xmlrpc",
                     "deserialization", "cross-site request forgery")
    if any(h in title or h in category for h in exploit_hints):
        score += 0.8

    # has a fix available?
    if f.get("fixed_version"):
        score -= 0.3
    elif f.get("installed_version") and f.get("affected_versions"):
        score += 0.4  # vulnerable version + no known fix -> higher exposure

    # evidence richness
    evidence_count = len(f.get("evidence") or [])
    if evidence_count >= 3:
        score += 0.2

    # real-world exploitation intel (EPSS + CISA KEV), stored in finding extra
    extra = f.get("extra") or {}
    epss = extra.get("epss_score")
    kev = extra.get("kev")
    factors = {"cvss": round(cvss, 2) if isinstance(cvss, (int, float)) and cvss > 0 else None}
    if isinstance(epss, (int, float)) and epss > 0:
        # EPSS >= ~0.03 is "likely to be exploited"; top-percentile adds more
        if epss >= 0.9:
            score += 1.2
        elif epss >= 0.5:
            score += 0.9
        elif epss >= 0.1:
            score += 0.5
        elif epss >= 0.03:
            score += 0.3
        if float(extra.get("epss_percentile") or 0) >= 0.99:
            score += 0.4
        factors["epss"] = epss
    if isinstance(kev, dict) and kev.get("known_exploited"):
        # confirmed exploitation in the wild: treat as actively exploitable
        score = max(score, 7.0)
        score += 0.5
        factors["kev"] = True

    score = max(0.0, min(10.0, score))
    label = _label(score)
    return {"score": round(score, 1), "label": label, "raw": round(score, 1),
            "factors": factors}


def _label(score: float) -> str:
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score >= 2.0:
        return "Low"
    return "Info"


def risk_summary(findings: List[dict]) -> Dict[str, Any]:
    if not findings:
        return {"score": 0.0, "label": "Info", "counts": _zero_counts(),
                "top": [], "level": "low"}
    scored = []
    for f in findings:
        s = score_finding(f)
        f = dict(f)
        f["risk"] = s
        scored.append(f)
    counts = _zero_counts()
    for f in scored:
        counts[f["risk"]["label"].lower()] += 1
    # overall score: weighted by severity+confidence, penalize confirmed high
    total = 0.0
    weights = 0.0
    for f in scored:
        sev = Severity.from_value(f["severity"])
        w = sev.rank + 1
        total += f["risk"]["score"] * w
        weights += w
    overall = round(total / weights, 1) if weights else 0.0
    scored.sort(key=lambda x: x["risk"]["score"], reverse=True)
    level = _overall_level(overall, counts)
    return {
        "score": overall, "label": _label(overall), "level": level,
        "counts": counts, "top": scored[:5],
    }


def _zero_counts() -> Dict[str, int]:
    return {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}


def _overall_level(score: float, counts: Dict[str, int]) -> str:
    if counts.get("critical") and score >= 7:
        return "high"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"
