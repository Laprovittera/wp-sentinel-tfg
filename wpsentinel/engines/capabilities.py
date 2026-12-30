"""Capability matrix.

Every engine declares the capabilities it can provide. The orchestrator uses
this catalogue to:

- decide what the target actually needs (WordPress? WAF? parameters? TLS?);
- avoid duplicating work (if Wapiti already crawled, Katana re-crawls only on
  the deep profile);
- report which capabilities a scan covered and which were left uncovered
  (missing tool, unconfigured provider...).

Adding a tool is therefore gated on "does it add a capability the matrix
lacks?" - a tool that repeats an existing capability without increasing
coverage is not integrated.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

CAPABILITY_CATALOG: Dict[str, str] = {
    "recon": "DNS / port / service reconnaissance",
    "dns_enum": "DNS record / zone enumeration",
    "subdomain_enum": "passive subdomain enumeration",
    "port_scan": "open port + service detection",
    "http_probe": "HTTP(S) reachability probing",
    "waf_detection": "WAF / reverse proxy detection",
    "tech_detection": "technology fingerprinting",
    "wordpress_detection": "WordPress detection",
    "plugin_enum": "WordPress plugin enumeration",
    "theme_enum": "WordPress theme enumeration",
    "user_enum": "WordPress user/author enumeration",
    "vuln_detection": "template/known CVE scanning",
    "vuln_intel": "vulnerability database lookup (providers)",
    "crawling": "crawl the application",
    "content_discovery": "bruteforce/path discovery",
    "sqli": "SQL injection testing",
    "xss": "XSS testing",
    "ssti": "server-side template injection testing",
    "tls": "TLS / SSL configuration analysis",
    "params_testing": "parameter / payload testing",
    "api_testing": "REST / JSON body / API testing",
    "file_disclosure": "file disclosure / directory traversal",
    "command_execution": "command / code execution detection",
    "xxe": "XXE testing",
    "ldapi": "LDAP injection testing",
    "upload_testing": "file upload validation",
    "ssrf": "SSRF detection",
    "csrf": "CSRF testing",
    "open_redirect": "open redirect detection",
    "passive_scan": "passive vulnerability scanning",
    "active_scan": "active vulnerability scanning",
    "fuzzing": "parameter/content fuzzing",
    "security_headers": "security header checks",
    "cors_testing": "CORS configuration checks",
    "rest_testing": "REST API specific checks",
    "xmlrpc_testing": "XML-RPC checks",
    "wp_checks": "WordPress configuration/behaviour checks",
    "hardening_audit": "structured CIS-style WordPress hardening audit",
    "config_backup": "backup / config file exposure",
    "exposure": "sensitive file / directory exposure",
}


def capabilities_matrix() -> List[dict]:
    """Per-engine capability declarations + install state."""
    from .registry import installed_status
    rows = []
    for e in installed_status():
        rows.append({
            "name": e["name"],
            "display_name": e["display_name"],
            "installed": e["installed"],
            "found_version": e.get("found_version"),
            "builtin": e.get("builtin"),
            "capabilities": e.get("capabilities") or [],
        })
    return rows


def capabilities_by_engine() -> Dict[str, List[str]]:
    from .registry import engine_classes
    out = {}
    for name, cls in engine_classes().items():
        out[name] = list(cls.capabilities)
    return out


def covered_capabilities(engine_results: List[dict],
                         findings: Optional[List[dict]] = None) -> Dict[str, Any]:
    """Given persisted engine results, compute covered capabilities.

    An engine "covers" a capability when it ran successfully (completed) or
    is a builtin that ran. Failed/skipped/not_installed engines contribute
    nothing, so the UI can show exactly what was actually covered.

    When ``findings`` is supplied, counts come from the real persisted
    findings' ``source_engines`` (unique finding IDs per capability, with a
    per-engine breakdown). Without it, legacy callers can still pass a
    precomputed ``findings`` integer on each engine row.

    The ``intel`` pseudo-engine (vulnerability database lookups) is mapped to
    the ``vuln_intel`` capability.
    """
    from .registry import get_engine
    _pseudo = {"intel": ["vuln_intel"]}
    finding_ids_by_engine: Dict[str, set[str]] = {}
    if findings is not None:
        for idx, finding in enumerate(findings):
            fid = str(finding.get("id") or f"finding-{idx}")
            for src in finding.get("source_engines") or []:
                src = str(src)
                if not src:
                    continue
                finding_ids_by_engine.setdefault(src, set()).add(fid)
                if ":" in src:
                    finding_ids_by_engine.setdefault(src.split(":", 1)[0], set()).add(fid)
    covered: Dict[str, Dict[str, Any]] = {}
    for r in engine_results:
        name = r.get("engine") or ""
        state = r.get("state") or ""
        if state not in ("completed", "partial"):
            continue
        if name in _pseudo:
            caps = _pseudo[name]
        else:
            try:
                caps = get_engine(name).capabilities
            except Exception:
                caps = []
        for cap in caps:
            entry = covered.setdefault(cap, {"engines": [], "findings": 0})
            if name not in entry["engines"]:
                entry["engines"].append(name)
            if findings is None:
                entry["findings"] += r.get("findings") or 0
            else:
                ids = entry.setdefault("_finding_ids", set())
                ids.update(finding_ids_by_engine.get(name, set()))
    if findings is not None:
        for entry in covered.values():
            ids = entry.pop("_finding_ids", set())
            entry["findings"] = len(ids)
            entry["by_engine"] = {
                name: len(finding_ids_by_engine.get(name, set()))
                for name in entry["engines"]
            }
    return covered


def missing_capabilities(covered: Dict[str, Any]) -> List[str]:
    """Capabilities the scan did not cover (to surface gaps in coverage)."""
    return [cap for cap in CAPABILITY_CATALOG if cap not in covered]


def capability_status() -> List[dict]:
    """Full matrix: capability -> engines able to provide it (+ installed)."""
    matrix: Dict[str, dict] = {}
    for row in capabilities_matrix():
        for cap in row["capabilities"]:
            entry = matrix.setdefault(cap, {"capability": cap, "engines": [], "installed": []})
            entry["engines"].append(row["name"])
            if row["installed"]:
                entry["installed"].append(row["name"])
    out = []
    for cap, desc in CAPABILITY_CATALOG.items():
        entry = matrix.get(cap, {"capability": cap, "engines": [], "installed": []})
        entry["description"] = desc
        entry["covered"] = bool(entry["installed"])
        out.append(entry)
    return out
