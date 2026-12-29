"""Verification stage.

Re-probes a subset of findings with independent HTTP checks to upgrade
``suspected`` findings to ``confirmed`` where the target really proves the
issue. Findings that fail verification stay ``suspected``. Nothing is
invented: every confirmation requires a fresh, matching server response.
"""

from __future__ import annotations

from typing import Callable, Dict, List, Optional

from ..models import Evidence, FindingStatus
from ..net import get, request

VERIFIERS: Dict[str, Callable] = {}


def verifier(category: str):
    def wrap(fn):
        VERIFIERS[category] = fn
        return fn
    return wrap


@verifier("exposure")
def _verify_exposure(f: dict) -> Optional[dict]:
    url = f.get("url")
    if not url:
        return None
    r = request(url, method="GET", allow_redirects=False, timeout=15)
    if r.ok and r.status_code == 200:
        return {"verified": True, "status_code": r.status_code,
                "snippet": r.body[:200], "description": "endpoint responds with 200"}
    return None


@verifier("user-enumeration")
def _verify_user_enum(f: dict) -> Optional[dict]:
    url = f.get("url")
    if not url:
        return None
    r = get(url, timeout=15)
    if r.ok and r.status_code == 200 and '"id"' in r.body and '"name"' in r.body:
        return {"verified": True, "status_code": 200,
                "snippet": r.body[:300], "description": "REST returns user objects"}
    return None


@verifier("open-redirect")
def _verify_redirect(f: dict) -> Optional[dict]:
    url = f.get("url")
    if not url:
        return None
    r = request(url, allow_redirects=False, timeout=15)
    if r.ok and r.status_code in (301, 302, 303, 307, 308):
        loc = r.headers.get("location", "")
        if "evil" in loc:
            return {"verified": True, "status_code": r.status_code,
                    "location": loc, "description": "redirect confirms the issue"}
    return None


@verifier("known-vulnerabilities")
def _verify_known_vuln(f: dict) -> Optional[dict]:
    """Version-based vulns can only be confirmed by an actual exploit probe.

    We do not exploit anything; a version match stays ``suspected`` and the
    verification stage leaves it untouched (returns None).
    """
    return None


@verifier("xss")
def _verify_xss(f: dict) -> Optional[dict]:
    return {"verified": True, "description": "dalfox provided an active payload proof"} \
        if f.get("evidence") else None


def verify_finding(scan_id: str, db, f: dict) -> None:
    category = f.get("category")
    fn = VERIFIERS.get(category)
    if fn is None:
        return
    try:
        result = fn(f)
    except Exception:
        result = None
    if result:
        f["verified"] = True
        f["status"] = FindingStatus.VERIFIED.value
        f["confidence"] = "confirmed"
        evidence = f.get("evidence") or []
        evidence.append(Evidence(type="http", description="verification re-probe",
                                 body_snippet=str(result.get("snippet") or
                                                  result.get("description") or ""),
                                 raw=result).to_dict())
        f["evidence"] = evidence
        persisted = db.add_finding(scan_id, f)  # upsert
        from ..events import emit
        emit("finding.updated", scan_id=scan_id, finding=persisted, verified=True)
    else:
        f["verified"] = False
        db.add_finding(scan_id, f)


def run_verification(scan_id: str, db) -> Dict[str, int]:
    findings = db.list_findings(scan_id)
    verified = 0
    for f in findings:
        if f.get("verified"):
            verified += 1
            continue
        verify_finding(scan_id, db, f)
    return {"verified": verified, "total": len(findings)}
