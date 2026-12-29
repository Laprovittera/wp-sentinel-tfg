"""wafw00f JSON parser -> WAF technology finding.

wafw00f ``--json`` emits::

    [{"url": "...", "detected": true, "firewall": "Cloudflare"}]
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from ..models import Evidence, Finding, FindingStatus, Severity
from ..engines.base import ParsedResult
from ..models import Confidence, Technology


def parse_wafw00f_json(data: str) -> ParsedResult:
    findings: List[Finding] = []
    techs: List[Technology] = []
    stats: Dict[str, Any] = {"targets": 0, "waf_detected": 0}
    try:
        doc = json.loads(data)
    except json.JSONDecodeError:
        return ParsedResult(stats={"error": "not json"})
    if not isinstance(doc, list):
        doc = [doc]
    for t in doc:
        if not isinstance(t, dict):
            continue
        stats["targets"] = stats.get("targets", 0) + 1
        url = t.get("url") or ""
        detected = bool(t.get("detected"))
        waf = t.get("firewall") or t.get("waf")
        if detected and waf:
            stats["waf_detected"] = stats.get("waf_detected", 0) + 1
            techs.append(Technology(str(waf), category="waf", confidence="confirmed",
                                    source="wafw00f",
                                    evidence=[Evidence(type="snippet",
                                                       description="wafw00f detection",
                                                       body_snippet=str(waf))]))
            findings.append(Finding(
                title=f"Web Application Firewall detected: {waf}",
                description=f"wafw00f identified a WAF ({waf}) protecting {url}. "
                            "Scanners should adjust their concurrency and payload "
                            "behavior accordingly.",
                severity=Severity.INFO, confidence=Confidence.CONFIRMED,
                status=FindingStatus.VERIFIED, category="waf", url=url,
                component=str(waf), component_type="waf",
                evidence=[Evidence(type="snippet", description="wafw00f result",
                                   body_snippet=f"detected={detected} firewall={waf}")]))
        elif detected and not waf:
            techs.append(Technology("WAF (unidentified)", category="waf",
                                    confidence="high", source="wafw00f"))
    return ParsedResult(findings=findings, technologies=techs, stats=stats,
                        summary=f"{stats['waf_detected']} WAF(s) detected")
