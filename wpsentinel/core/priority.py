"""Canonical finding-priority calculation.

Every persisted priority is produced by :func:`compute_priority`; consumers
must use the stored score and band rather than deriving their own ranking.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any

# CVSS is impact/severity and EPSS estimates exploitation likelihood. Give
# likelihood a modest majority while retaining material impact contribution.
EPSS_WEIGHT = 0.60
CVSS_WEIGHT = 0.40

# KEV occupies a reserved range so an actively exploited issue always wins.
KEV_PRIORITY_SCORE = 1000
KEV_MIN_PRIORITY_SCORE = 900
MAX_NON_KEV_PRIORITY_SCORE = KEV_MIN_PRIORITY_SCORE - 1

# Band boundaries are shared by CVE-derived and severity-fallback scores.
LOW_MIN_PRIORITY_SCORE = 200
MEDIUM_MIN_PRIORITY_SCORE = 400
HIGH_MIN_PRIORITY_SCORE = 600
CRITICAL_MIN_PRIORITY_SCORE = 800

# Non-CVE findings (and CVEs with no usable EPSS/CVSS data) retain their
# native severity, positioned inside the matching band and below all KEV.
SEVERITY_FALLBACK_SCORES = {
    "info": 100,
    "low": 300,
    "medium": 500,
    "high": 700,
    "critical": 850,
}

PRIORITY_RULE_DESCRIPTION = (
    "KEV overrides all other scores (1000); otherwise CVEs with both EPSS and "
    "CVSS use 60% EPSS + 40% normalized CVSS, scaled to 0-899. Findings without "
    "a CVE, or with either intel signal missing, fall back to native severity. Bands: "
    "CRITICAL >=800, HIGH >=600, MEDIUM >=400, LOW >=200, INFO <200."
)


def effective_cvss(finding: Mapping[str, Any]) -> float | None:
    """Return a usable CVSS score, or None when it is missing/zero without vector.

    A null/absent value or numeric 0 without a CVSS vector is treated exactly
    like missing intelligence so the documented native-severity fallback applies.
    ``0`` accompanied by a vector is kept as a present value.
    """
    raw = finding.get("cvss")
    extra = finding.get("extra")
    if not isinstance(extra, Mapping):
        extra = {}
    vector = (finding.get("cvss_vector") or extra.get("cvss_vector")
              or finding.get("vector") or extra.get("vector"))
    if isinstance(raw, Mapping):
        vector = vector or raw.get("vector") or raw.get("cvss_vector")
        raw = raw.get("base_score", raw.get("score"))
    if raw is None or isinstance(raw, bool):
        return None
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    if value == 0 and not vector:
        return None
    return value


def compute_priority(finding: Mapping[str, Any]) -> tuple[int, str]:
    """Return the canonical ``(priority_score, priority_band)`` for a finding.

    KEV is an unconditional override. CVEs combine normalized EPSS and CVSS
    only when both signals are usable; if either is absent, priority falls back
    to the finding's own severity. Findings without a CVE always use that
    severity fallback.
    """
    extra = finding.get("extra")
    if not isinstance(extra, Mapping):
        extra = {}

    kev = finding.get("kev") or extra.get("kev") or {}
    if isinstance(kev, Mapping):
        is_kev = bool(kev.get("known_exploited"))
    else:
        is_kev = bool(kev)

    raw_cves = finding.get("cve") or []
    if isinstance(raw_cves, str):
        raw_cves = [raw_cves]
    has_cve = any(str(cve).strip() for cve in raw_cves) \
        if isinstance(raw_cves, (list, tuple, set)) else bool(raw_cves)

    def normalize(value: Any, maximum: float) -> float | None:
        if value is None or isinstance(value, bool):
            return None
        try:
            number = float(value)
        except (TypeError, ValueError):
            return None
        if not math.isfinite(number):
            return None
        return min(max(number, 0.0), maximum) / maximum

    epss_data = finding.get("epss")
    epss_value = finding.get("epss_score", extra.get("epss_score"))
    if isinstance(epss_data, Mapping):
        epss_value = epss_data.get("score", epss_value)
    epss = normalize(epss_value, 1.0)
    cvss = normalize(effective_cvss(finding), 10.0)

    if is_kev:
        score = KEV_PRIORITY_SCORE
    elif not has_cve or epss is None or cvss is None:
        severity = finding.get("severity", "info")
        severity = getattr(severity, "value", severity)
        severity_name = str(severity or "info").strip().lower()
        if severity_name == "informational":
            severity_name = "info"
        elif severity_name == "moderate":
            severity_name = "medium"
        score = SEVERITY_FALLBACK_SCORES.get(severity_name, SEVERITY_FALLBACK_SCORES["info"])
    else:
        # This branch is reached only when both normalized signals are present.
        score = round(
            (EPSS_WEIGHT * (epss or 0.0) + CVSS_WEIGHT * (cvss or 0.0))
            * MAX_NON_KEV_PRIORITY_SCORE
        )
        score = min(max(score, 0), MAX_NON_KEV_PRIORITY_SCORE)

    if score >= CRITICAL_MIN_PRIORITY_SCORE:
        band = "CRITICAL"
    elif score >= HIGH_MIN_PRIORITY_SCORE:
        band = "HIGH"
    elif score >= MEDIUM_MIN_PRIORITY_SCORE:
        band = "MEDIUM"
    elif score >= LOW_MIN_PRIORITY_SCORE:
        band = "LOW"
    else:
        band = "INFO"
    return int(score), band


PRIORITY_BANDS = ("critical", "high", "medium", "low", "info")


def priority_band_counts(findings: list[Mapping[str, Any]]) -> dict[str, int]:
    """Count findings by persisted priority band (same rule as the HTML report)."""
    counts = {band: 0 for band in PRIORITY_BANDS}
    for finding in findings:
        band = str(finding.get("priority_band") or "INFO").strip().lower()
        if band not in counts:
            band = "info"
        counts[band] += 1
    return counts


def engine_finding_counts(findings: list[Mapping[str, Any]]) -> dict[str, int]:
    """Count findings attributed to each source engine (including intel bases)."""
    counts: dict[str, int] = {}
    for finding in findings:
        for src in finding.get("source_engines") or []:
            src = str(src)
            if not src:
                continue
            counts[src] = counts.get(src, 0) + 1
            if ":" in src:
                base = src.split(":", 1)[0]
                counts[base] = counts.get(base, 0) + 1
    return counts
