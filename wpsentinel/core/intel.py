"""Vulnerability intelligence facade used by the pipeline.

Consumes normalized component data (technologies + detected plugins/themes)
and produces enriched, deduplicated vulnerability findings via the external
VulnerabilityProvider implementations.

Status ladder (evidence-first, version matches never verify):

- SUSPECTED: single-source, version-fingerprint only.
- LIKELY:    two or more independent providers agree on the same CVE, or a
             provider reports concrete corroborating metadata. Still not
             actively verified.
- VERIFIED:  only ever set by the verification stage with fresh evidence.
"""

from __future__ import annotations

from typing import Any, Dict, List

from ..models import Evidence, Finding, FindingStatus, Severity
from ..events import emit
from ..engines.base import ScanContext
from ..models import Confidence
from .intelligence.sources import lookup_component_vulns, provider_status
from .versioning import clarify_unknown_installed, is_real_component, parse_version, version_is_affected


def run_component_intel(ctx: ScanContext) -> Dict[str, Any]:
    """Enrich detected plugins/themes/WordPress with intel findings."""
    from ..settings import get_settings
    if not get_settings().intel_enabled():
        ctx.log("Vulnerability intelligence disabled (INTEL_ENABLED=0)",
                engine="intel")
        return {"skipped": True, "reason": "disabled"}

    status = provider_status()
    enabled = [s for s in status if s["enabled"] and s["configured"]]
    if not enabled:
        ctx.log("No vulnerability intelligence providers configured",
                engine="intel")
        return {"skipped": True, "reason": "no providers configured"}

    consulted = []
    for s in status:
        if s["state"] in ("configured", "enabled"):
            consulted.append(s["name"])
    ctx.log(f"Intelligence providers consulted: {', '.join(consulted) or 'none'}",
            engine="intel")

    techs = ctx.db.list_technologies(ctx.scan_id)
    components = [t for t in techs
                  if t["category"] in ("plugin", "theme", "cms")
                  and is_real_component(t.get("name"))]
    if not components:
        ctx.log("No components to enrich", engine="intel")
        return {"components": 0, "providers": consulted}

    findings: List[Finding] = []
    stats: Dict[str, Any] = {"components": len(components), "vulns": 0,
                             "providers": consulted}
    ctx.log(f"Querying vulnerability intelligence for {len(components)} components",
            engine="intel")
    for t in components:
        if ctx.is_cancelled():
            break
        ctype = "plugin" if t["category"] == "plugin" else "theme"
        if t["category"] == "cms":
            continue
        try:
            vulns = lookup_component_vulns(t["name"], t.get("version"), ctype)
        except Exception as e:
            ctx.log(f"intel lookup failed for {t['name']}: {e}", level="error",
                    engine="intel")
            continue
        for v in vulns:
            if ctx.is_cancelled():
                break
            if not is_real_component(v.component):
                continue
            title = v.title or f"Vulnerability in {v.component}"
            applicability = version_is_affected(
                v.installed_version, v.fixed_version, v.affected_versions, title,
            )
            if applicability is False:
                continue
            installed_known = parse_version(v.installed_version) is not None
            if installed_known:
                n_sources = len(v.sources)
                if n_sources >= 2:
                    status_ = FindingStatus.LIKELY
                    confidence = Confidence.HIGH
                else:
                    status_ = FindingStatus.SUSPECTED
                    confidence = Confidence.MEDIUM
            else:
                # Unknown installed version: keep as a low-confidence suspected
                # match and state clearly that applicability was not confirmed.
                status_ = FindingStatus.SUSPECTED
                confidence = Confidence.LOW
            description = (v.description or
                           f"{v.component} has a known vulnerability "
                           f"(installed: {v.installed_version or 'unknown'}).")
            if not installed_known:
                description = clarify_unknown_installed(description)
            cvss = v.cvss if isinstance(v.cvss, (int, float)) and not isinstance(v.cvss, bool) and v.cvss > 0 else None
            finding = Finding(
                title=title,
                description=description,
                severity=Severity.from_value(v.severity),
                confidence=confidence,
                status=status_,
                category="known-vulnerabilities",
                component=v.component, component_type=v.component_type,
                installed_version=v.installed_version,
                affected_versions=v.affected_versions,
                fixed_version=v.fixed_version,
                cvss=cvss,
                references=v.references,
                cve=[v.cve] if v.cve else [],
                source_engines=[f"intel:{src}" for src in v.sources],
                evidence=[Evidence(
                    type="snippet",
                    description="vulnerability intelligence match",
                    body_snippet=f"{title} | sources: {', '.join(v.sources)}",
                    raw={**v.to_dict(), "detection_reason": "version fingerprint from intelligence providers"},
                )],
            )
            if installed_known and not v.cve and not v.references:
                finding.status = FindingStatus.DETECTED
                finding.confidence = Confidence.LOW
            findings.append(finding)
            stats["vulns"] = stats.get("vulns", 0) + 1

    for f in findings:
        f.scan_id = ctx.scan_id
        persisted = ctx.db.add_finding(ctx.scan_id, f.to_dict())
        emit("finding.created", scan_id=ctx.scan_id, finding=persisted,
             source="intelligence")
    ctx.log(f"Intelligence: {stats['vulns']} vulnerability record(s) mapped to "
            f"{stats['components']} component(s)", engine="intel")
    return stats
