"""Correlation engine.

The correlation step turns raw findings from many tools into ONE coherent
finding per real issue. Rules:

- Findings sharing the same CVE (and component) are merged.
- Findings without CVE but with the same component + normalized title
  (across different engines) are merged.
- Evidence and source engines are concatenated and de-duplicated.
- Status ladder (evidence-first, never a pure version match):

    verified/exploitable proof present          -> VERIFIED / EXPLOITABLE
    >=2 independent providers agree             -> LIKELY
    single source fingerprint                   -> SUSPECTED

- Confidence rises with the number of independent sources and the
  strongest observed status.

The same vulnerability reported by WPScan + Patchstack + NVD becomes ONE
finding whose ``sources`` list contains all three.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from ..models import Confidence, FindingStatus
from ..storage.database import Database

_KEYWORDS_RE = re.compile(r"[^a-z0-9]+")


def _norm_title(title: str) -> str:
    return _KEYWORDS_RE.sub(" ", title.lower()).strip()


def correlate(scan_id: str, db: Database) -> Tuple[int, int]:
    """Run correlation over all findings of a scan.

    Returns (merged_groups, removed_count).
    """
    findings = db.list_findings(scan_id)
    if not findings:
        return 0, 0

    groups: Dict[str, List[dict]] = {}
    order: List[str] = []

    def _group_key(f: dict) -> str:
        cves = f.get("cve") or []
        if cves:
            cve = sorted(cves)[0]
            comp = f.get("component") or ""
            return f"cve:{cve}:{comp}"
        comp = f.get("component") or ""
        cat = f.get("category") or ""
        norm = _norm_title(f.get("title") or "")
        return f"nr:{comp}:{cat}:{norm}"

    for f in findings:
        key = _group_key(f)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)

    merged_groups = 0
    removed = 0
    for key in order:
        group = groups[key]
        if len(group) == 1:
            continue
        group.sort(key=lambda f: (-_sev_rank(f.get("severity")),
                                  f.get("created_at") or 0,
                                  f.get("id") or ""))
        keep = group[0]
        duplicates = group[1:]
        merged_groups += 1
        sources = _uniq(list(keep.get("source_engines") or []) +
                        [s for d in duplicates for s in (d.get("source_engines") or [])])
        evidence = list(keep.get("evidence") or [])
        for d in duplicates:
            for e in (d.get("evidence") or []):
                if e not in evidence:
                    evidence.append(e)
        refs = _uniq(list(keep.get("references") or []) +
                     [r for d in duplicates for r in (d.get("references") or [])])
        cves = _uniq(list(keep.get("cve") or []) +
                     [c for d in duplicates for c in (d.get("cve") or [])])

        status_, confidence = _merged_status(group, sources)

        db.update_finding(scan_id, keep["id"],
                          confidence=confidence.value,
                          status=status_.value,
                          verified=status_ >= FindingStatus.VERIFIED)
        db.merge_findings(scan_id, keep["id"], [d["id"] for d in duplicates])
        removed += len(duplicates)
    return merged_groups, removed


def _merged_status(group: List[dict], sources: List[str]) -> Tuple[FindingStatus, Confidence]:
    """Compute the merged status + confidence for a correlated group."""
    statuses = [FindingStatus.from_value(f.get("status")) for f in group]
    # independent intelligence providers / engine sources (intel: prefix removed)
    indep = _uniq([s.replace("intel:", "") for s in sources])
    n_src = len(indep)

    if _has_proof(group):
        return FindingStatus.EXPLOITABLE if FindingStatus.EXPLOITABLE in statuses \
            else FindingStatus.VERIFIED, Confidence.CONFIRMED
    if any(s >= FindingStatus.VERIFIED for s in statuses):
        return FindingStatus.VERIFIED, Confidence.CONFIRMED
    if n_src >= 2:
        return FindingStatus.LIKELY, Confidence.HIGH
    if FindingStatus.SUSPECTED in statuses:
        return FindingStatus.SUSPECTED, Confidence.MEDIUM
    return FindingStatus.DETECTED, Confidence.LOW


def _has_proof(group: List[dict]) -> bool:
    for f in group:
        for e in (f.get("evidence") or []):
            if e.get("raw") and isinstance(e["raw"], dict) and e["raw"].get("poc"):
                return True
            if f.get("extra", {}).get("curl-command"):
                return True
        if f.get("status") in ("exploitable", "verified"):
            return True
    return False


def _sev_rank(sev: str) -> int:
    return {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}.get(sev or "info", 1)


def _uniq(lst: List[str]) -> List[str]:
    seen = set()
    out = []
    for i in lst:
        if i and i not in seen:
            seen.add(i)
            out.append(i)
    return out
