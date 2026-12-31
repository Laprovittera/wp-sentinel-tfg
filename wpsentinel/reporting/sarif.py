"""SARIF 2.1.0 export.

Produces a SARIF log that standard tooling (GitHub Code Scanning, Azure,
Semgrep CI, ...) can ingest. Every finding maps to a SARIF ``result``;
severity levels follow the standard error/warning/note/none taxonomy.

Reference: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List
from urllib.parse import urljoin, urlparse

from ..storage.database import Database
from ..core.priority import PRIORITY_RULE_DESCRIPTION, effective_cvss

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVELS = {"critical": "error", "high": "error", "medium": "warning",
          "low": "note", "info": "note"}
RANKS = {"critical": 10.0, "high": 8.0, "medium": 5.0, "low": 2.0, "info": 0.0}


def _unique_preserve_order(values: Any) -> List[Any]:
    """Deduplicate a list while keeping the first occurrence order."""
    if not isinstance(values, (list, tuple)):
        return []
    out: List[Any] = []
    seen = set()
    for value in values:
        key = json.dumps(value, sort_keys=True, default=str) \
            if isinstance(value, (dict, list)) else f"{type(value).__name__}:{value}"
        if key in seen:
            continue
        seen.add(key)
        out.append(value)
    return out


def _refs(finding: Dict[str, Any]) -> List[str]:
    raw = finding.get("refs") or "[]"
    if isinstance(raw, str):
        try:
            return json.loads(raw) or []
        except Exception:
            return []
    return list(raw or [])


def _rule_id(finding: Dict[str, Any]) -> str:
    return f"WP-SENTINEL/{finding.get('category') or 'finding'}"


def _base_url(target: Dict[str, Any]) -> str:
    base = str(target.get("base_url") or target.get("raw") or "").strip()
    if base and "://" not in base:
        base = "https://" + base
    return base.rstrip("/")


def _absolute_uri(value: Any, base: str) -> str:
    raw = str(value or "").strip()
    if raw:
        if urlparse(raw).scheme in ("http", "https"):
            return raw
        if raw.startswith("//"):
            return f"{urlparse(base).scheme or 'https'}:{raw}"
    if not base:
        return raw if urlparse(raw).scheme in ("http", "https") else ""
    return urljoin(base + "/", raw.lstrip("/")) if raw else base


def _evidence_properties(evidence: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(evidence, list):
        return out
    for item in evidence:
        if not isinstance(item, dict):
            continue
        snippet = item.get("body_snippet") or item.get("description") or ""
        entry = {
            "type": item.get("type"),
            "description": item.get("description"),
            "body_snippet": str(snippet)[:500],
        }
        if entry["body_snippet"]:
            out.append(entry)
    return out


def render_sarif(scan_id: str, db: Database) -> str:
    scan = db.get_scan(scan_id) or {}
    target = db.get_target(scan_id) or {}
    base_url = _base_url(target)
    findings = db.list_findings(scan_id)

    rules: Dict[str, dict] = {}
    results: List[dict] = []
    for f in findings:
        rid = _rule_id(f)
        rule = rules.setdefault(rid, {
            "id": rid,
            "name": f.get("category") or "finding",
            "shortDescription": {"text": f.get("title", "")},
            "fullDescription": {"text": f.get("description") or ""},
            "defaultConfiguration": {"level": LEVELS.get(f.get("severity"), "note")},
            "properties": {
                "severity": f.get("severity"),
                "tags": [],
            },
        })
        if f.get("cve"):
            rule["properties"]["tags"].extend(f["cve"])
        if f.get("remediation"):
            rule["help"] = {"text": f["remediation"]}

        result = {
            "ruleId": rid,
            "level": LEVELS.get(f.get("severity"), "note"),
            "rank": RANKS.get(f.get("severity"), 0.0),
            "message": {"text": f.get("title", "")},
            "properties": {
                "status": f.get("status"),
                "confidence": f.get("confidence"),
                "category": f.get("category"),
                "component": f.get("component"),
                "installedVersion": f.get("installed_version"),
                "fixedVersion": f.get("fixed_version"),
                "scan_id": scan_id,
            },
        }
        uri = _absolute_uri(f.get("url"), base_url)
        if uri:
            result["locations"] = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                },
            }]
        if f.get("parameter"):
            result["properties"]["parameter"] = f["parameter"]
        evidence_props = _evidence_properties(f.get("evidence"))
        if evidence_props:
            result["properties"]["evidence"] = evidence_props
        cvss = effective_cvss(f)
        if cvss is not None and cvss > 0:
            result["properties"]["cvss"] = cvss
        result["properties"]["priority_score"] = f.get("priority_score", 0)
        result["properties"]["priority_band"] = f.get("priority_band", "INFO")
        if f.get("cve"):
            result["properties"]["cves"] = f["cve"]
        ex = f.get("extra") or {}
        if isinstance(ex.get("epss_score"), (int, float)):
            result["properties"]["epss_score"] = ex["epss_score"]
        if ex.get("kev", {}).get("known_exploited"):
            result["properties"]["cisa_kev"] = True
        results.append(result)

    ordered_rules = list(rules.values())
    # SARIF's schema requires unique items in tags (property bags) and in the
    # driver rules array. Rules are already keyed by id; dedupe every tag list
    # that is emitted, plus the cves convenience list, preserving first order.
    for rule in ordered_rules:
        props = rule.get("properties")
        if isinstance(props, dict) and isinstance(props.get("tags"), list):
            props["tags"] = _unique_preserve_order(props["tags"])
    rule_indices = {rule["id"]: index for index, rule in enumerate(ordered_rules)}
    for result in results:
        result["ruleIndex"] = rule_indices[result["ruleId"]]
        props = result.get("properties")
        if isinstance(props, dict):
            if isinstance(props.get("tags"), list):
                props["tags"] = _unique_preserve_order(props["tags"])
            if isinstance(props.get("cves"), list):
                props["cves"] = _unique_preserve_order(props["cves"])

    run = {
        "tool": {
            "driver": {
                "name": "WP Sentinel Pro by Pentware",
                "version": "1.0.0",
                "semanticVersion": "1.0.0",
                "rules": ordered_rules,
            },
        },
        "automationDetails": {
            "id": f"scan/{scan_id}",
            "guid": scan_id,
        },
        "columnKind": "utf16CodeUnits",
        "results": results,
        "properties": {
            "target": base_url or None,
            "profile": scan.get("profile"),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "priority_rule": PRIORITY_RULE_DESCRIPTION,
        },
    }
    sarif = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [run],
    }
    return json.dumps(sarif, indent=2, default=str)
