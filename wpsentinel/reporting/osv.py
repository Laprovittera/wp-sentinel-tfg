"""OSV (Open Source Vulnerabilities) export.

Serializes scan findings as OSV-format vulnerability records so they can be
consumed by OSV-style tooling, VEX pipelines or vulnerability trackers.

Reference: https://ossf.github.io/osv-schema/
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ..storage.database import Database
from ..core.priority import PRIORITY_RULE_DESCRIPTION

OSV_SCHEMA_VERSION = "1.6.0"
ECOSYSTEM = "Packagist"  # WordPress plugins are commonly mirrored on Packagist


def _refs(finding: Dict[str, Any]) -> List[str]:
    raw = finding.get("refs") or "[]"
    if isinstance(raw, str):
        try:
            return json.loads(raw) or []
        except Exception:
            return []
    return list(raw or [])


def _osv_id(finding: Dict[str, Any], scan_id: str, idx: int) -> str:
    cves = finding.get("cve") or []
    if cves:
        return cves[0]
    return f"WPSENTINEL-{scan_id[:8]}-{idx}"


def _parse_versions(versions) -> List[str]:
    if not versions:
        return []
    if isinstance(versions, str):
        return [v.strip() for v in versions.split(",") if v.strip()]
    return [str(v) for v in versions]


def _severity(finding: Dict[str, Any]) -> List[dict]:
    out = []
    if finding.get("cvss") is not None:
        score = finding["cvss"]
        if isinstance(score, (int, float)):
            out.append({"type": "CVSS_V3", "score": float(score)})
    return out


def render_osv(scan_id: str, db: Database) -> str:
    scan = db.get_scan(scan_id) or {}
    target = db.get_target(scan_id) or {}
    findings = db.list_findings(scan_id)

    records: List[dict] = []
    for idx, f in enumerate(findings):
        cves = f.get("cve") or []
        affected: List[dict] = []
        if f.get("component"):
            package: Dict[str, Any] = {"name": f["component"], "ecosystem": ECOSYSTEM}
            entry: Dict[str, Any] = {"package": package}
            if f.get("affected_versions") or f.get("installed_version"):
                versions = _parse_versions(f.get("affected_versions"))
                installed = f.get("installed_version")
                if versions:
                    entry["ranges"] = [{
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}],
                    }]
                    entry["versions"] = versions
                elif installed:
                    entry["versions"] = [installed]
            affected.append(entry)

        record: Dict[str, Any] = {
            "schema_version": OSV_SCHEMA_VERSION,
            "id": _osv_id(f, scan_id, idx),
            "summary": f.get("title", ""),
            "details": (f.get("description") or "")[:4000],
            "aliases": list(cves),
            "modified": datetime.now(timezone.utc).isoformat(),
            "affected": affected,
            "references": [
                {"type": "WEB", "url": ref}
                for ref in _refs(f)
                if isinstance(ref, str) and ref.startswith("http")
            ],
        }
        if f.get("published") or f.get("created_at"):
            record["published"] = f.get("published") or \
                datetime.fromtimestamp(f.get("created_at"), timezone.utc).isoformat()
        sev = _severity(f)
        if sev:
            record["severity"] = sev
        record["database_specific"] = {
            "scan_id": scan_id,
            "target": target.get("target"),
            "finding_id": f.get("id"),
            "severity": f.get("severity"),
            "confidence": f.get("confidence"),
            "status": f.get("status"),
            "category": f.get("category"),
            "priority_score": f.get("priority_score", 0),
            "priority_band": f.get("priority_band", "INFO"),
            "priority_rule": PRIORITY_RULE_DESCRIPTION,
        }
        ex = f.get("extra") or {}
        if isinstance(ex.get("epss_score"), (int, float)):
            record["database_specific"]["epss_score"] = ex["epss_score"]
        if ex.get("kev", {}).get("known_exploited"):
            record["database_specific"]["cisa_kev"] = True
        records.append(record)

    return json.dumps(records, indent=2, default=str)
