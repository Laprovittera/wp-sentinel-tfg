"""Wapiti result parser.

Converts Wapiti's JSON report (``-f json``) and its crawl session database
into the internal finding/endpoint/technology models. Real vulnerabilities
live under ``vulnerabilities`` (attack-level > 0), informational results
under ``additionals`` (level 0, e.g. unusual HTTP methods, tech fingerprints).
Crawled URLs are read from Wapiti's SQLite session store (``paths`` +
``responses`` tables) so crawling results become searchable endpoints.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..engines.base import ParsedResult
from ..models import Confidence, Endpoint, Evidence, Finding, FindingStatus, Severity, Technology

_CWE_RE = re.compile(r"CWE-(\d+)")

LEVEL_TO_SEVERITY = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}

# Injection findings need a differential/active proof in Wapiti's reported
# evidence; a reproduction curl command alone is not proof of injection.
_INJECTION_CATEGORIES = {
    "sql-injection", "ldap-injection", "xss", "command-execution", "xxe",
    "ssrf", "crlf-injection", "open-redirect",
}
_PROOF_MARKERS = (
    "time-based", "caused a", "able to inject", "was able to inject",
    "command executed", "code execution", "alert(1)", "<script>", "injected",
)


def _has_differential_proof(it: dict, category: str) -> bool:
    if category not in _INJECTION_CATEGORIES:
        return True
    text = " ".join(str(it.get(k) or "") for k in ("info", "detail", "response", "evidence")).lower()
    return any(marker in text for marker in _PROOF_MARKERS)

# Wapiti category -> internal category (with a sensible fallback)
CATEGORY_MAP = {
    "sql injection": "sql-injection",
    "blind sql injection": "sql-injection",
    "xss": "xss",
    "reflected cross site scripting": "xss",
    "stored cross site scripting": "xss",
    "stored html injection": "xss",
    "command execution": "command-execution",
    "file": "file-disclosure",
    "directory traversal": "file-disclosure",
    "xxe": "xxe",
    "ldap injection": "ldap-injection",
    "open redirect": "open-redirect",
    "backup file": "exposure",
    "csrf": "csrf",
    "crlf": "crlf-injection",
    "unrestricted upload": "upload",
    "ssl/tls": "tls",
    "http methods": "http-methods",
    "ssrf": "ssrf",
    "shellshock": "command-execution",
    "log4shell": "rce",
    "htaccess": "config-exposure",
    "bruteforce": "auth",
    "weak credentials": "auth",
    "methods": "http-methods",
    "hidden file": "exposure",
    "resource consumption": "dos",
    "internal server error": "error-handling",
    "cookie": "cookie-security",
    "content security policy": "security-header",
    "http security headers": "security-header",
}


def parse_wapiti_json(raw: str, session_dir: Optional[Path] = None,
                      base_url: str = "") -> ParsedResult:
    try:
        doc = json.loads(raw)
    except (ValueError, TypeError):
        return ParsedResult(summary="wapiti produced no parseable JSON",
                            stats={"note": "json decode failed"})

    result = ParsedResult(summary="", stats={})
    classifications = doc.get("classifications") or {}
    infos = doc.get("infos") or {}
    if isinstance(infos, dict):
        result.stats["crawled_pages"] = infos.get("crawled_pages_nbr", 0)
        result.summary = f"wapiti crawled {result.stats['crawled_pages']} page(s)"

    seen: set = set()

    def _consume(cat_name: str, items: List[dict], info_level: bool) -> None:
        for it in items or []:
            if not isinstance(it, dict):
                continue
            key = f"{it.get('module')}:{it.get('path')}:{it.get('parameter')}:{it.get('info', '')}"
            if key in seen:
                continue
            seen.add(key)
            url = it.get("path") or it.get("url") or base_url
            method = it.get("method") or it.get("http_method") or "GET"
            severity = LEVEL_TO_SEVERITY.get(it.get("level", 0), "info")
            title = cat_name or it.get("module", "wapiti finding")
            category = CATEGORY_MAP.get(str(title).lower(), _norm_category(title))
            cwe = _cwe_for(cat_name, classifications)
            differential = _has_differential_proof(it, category)
            if info_level or severity == "info":
                status = FindingStatus.DETECTED
                confidence = Confidence.MEDIUM
            elif not differential:
                status = FindingStatus.SUSPECTED
                confidence = Confidence.LOW
            else:
                status = FindingStatus.VERIFIED if (severity not in ("info", "low") or it.get("curl_command")) \
                    else FindingStatus.SUSPECTED
                confidence = Confidence.MEDIUM
            evidence = Evidence(
                type="http",
                description=it.get("info") or title,
                request=it.get("http_request"),
                headers=None,
                body_snippet=it.get("info") or None,
                raw=_evidence_raw(it, classifications),
            )
            f = Finding(
                title=f"{title}: {url}",
                description=(it.get("info") or "")[:2000],
                severity=Severity.from_value(severity),
                confidence=confidence,
                status=status,
                category=category,
                cwe=cwe,
                url=url,
                method=method,
                parameter=it.get("parameter"),
                component=None,
                references=_refs_for(cat_name, classifications),
                evidence=[evidence],
                source_engines=["wapiti"],
            )
            result.findings.append(f)

    for cat, items in (doc.get("vulnerabilities") or {}).items():
        _consume(cat, items, info_level=False)
    for cat, items in (doc.get("additionals") or {}).items():
        _consume(cat, items, info_level=True)

    # ------------------------------------------------------ crawl session
    if session_dir is not None:
        result.endpoints = _read_crawls(session_dir, base_url)
        if result.stats.get("crawled_pages"):
            result.stats["endpoints"] = len(result.endpoints)

    result.stats["categories"] = sorted({f.category for f in result.findings})
    result.stats["cwe"] = sorted({c for f in result.findings for c in f.cwe})
    if not result.summary:
        result.summary = f"wapiti: {len(result.findings)} finding(s)"
    return result


def _norm_category(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-") or "general"


def _cwe_for(cat_name: str, classifications: dict) -> List[str]:
    refs = (classifications.get(cat_name) or {}).get("ref") or {}
    out = []
    if isinstance(refs, dict):
        for key in refs:
            m = _CWE_RE.search(key)
            if m:
                out.append(f"CWE-{m.group(1)}")
    return out


def _refs_for(cat_name: str, classifications: dict) -> List[str]:
    refs = (classifications.get(cat_name) or {}).get("ref") or {}
    return list(refs.values()) if isinstance(refs, dict) else []


def _evidence_raw(it: dict, classifications: dict) -> dict:
    return {
        "tool": "wapiti",
        "module": it.get("module"),
        "info": it.get("info"),
        "curl_command": it.get("curl_command"),
        "wstg": it.get("wstg"),
        "classification": classifications.get(
            next((k for k in classifications if k.lower() in str(it.get("info", "")).lower() or k in (it.get("module") or "")), ""),
            {}).get("desc", ""),
        "detection_reason": "Wapiti active payload matched the target response",
    }


# ------------------------------------------------------------- crawls
def _read_crawls(session_dir: Path, base_url: str) -> List[Endpoint]:
    out: List[Endpoint] = []
    if not session_dir.is_dir():
        return out
    for db_file in session_dir.glob("*.db"):
        try:
            con = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True)
        except Exception:
            continue
        try:
            rows = con.execute(
                "SELECT p.path, p.method, r.status_code FROM paths p "
                "LEFT JOIN responses r ON p.response_id = r.response_id"
            ).fetchall()
        except Exception:
            rows = []
        con.close()
        for path, method, status in rows:
            if not path or not str(path).startswith(("http://", "https://")):
                continue
            out.append(Endpoint(
                url=path, method=method or "GET",
                status_code=status,
                engine="wapiti",
                extra={"is_wp": base_url and str(path).startswith(base_url.rstrip("/"))},
            ))
    # dedupe
    seen: set = set()
    dedup: List[Endpoint] = []
    for e in out:
        k = (e.url, e.method)
        if k in seen:
            continue
        seen.add(k)
        dedup.append(e)
    return dedup
