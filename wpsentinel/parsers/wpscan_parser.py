"""WPScan JSON parser -> normalized models.

Handles both the ``--format json`` single document and the ``--format jsonl``
line stream. Maps WPScan's vulnerability entries into the common Finding
model and marks version-based matches as SUSPECTED (not confirmed) since
WPScan output is fingerprint-driven unless otherwise verified.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

from ..models import Evidence, Finding, FindingStatus, Severity
from ..engines.base import ParsedResult
from ..models import Confidence, Technology
from ..core.versioning import (
    clarify_unknown_installed,
    is_real_component,
    parse_version,
    version_is_affected,
)

SEVERITY_BY_CVSS = {"9.0": "critical", "8.0": "high", "7.0": "high", "6.0": "medium",
                    "5.0": "medium", "4.0": "medium", "3.0": "low", "2.0": "low"}


def _version_str(v: Any) -> Optional[str]:
    """WPScan reports versions as either a plain string or a dict with the
    actual version under ``number`` (e.g. theme/plugin entries)."""
    if isinstance(v, dict):
        return v.get("number")
    return v


def _cve_list(refs: List[str], extra: Any = None) -> List[str]:
    """Extract CVE identifiers from WPScan references.

    WPScan often reports CVEs as ``2023-5692`` (no ``CVE-`` prefix), so bare
    numeric ids are normalized to the canonical ``CVE-YYYY-NNNN`` form. Only
    values that look like CVE identifiers are kept.
    """
    out: List[str] = []

    def _norm(v: Any) -> Optional[str]:
        if not isinstance(v, str):
            return None
        s = v.strip().upper()
        if s.startswith("CVE-"):
            return s
        if s.replace("-", "").isdigit() and "-" in s:
            return "CVE-" + s
        return None

    for r in refs:
        n = _norm(r)
        if n:
            out.append(n)
    for x in (extra if isinstance(extra, list) else [extra] if extra else []):
        n = _norm(x)
        if n:
            out.append(n)
    return list(dict.fromkeys(out))


def parse_wpscan_json(data: str, scan_url: str = "") -> ParsedResult:
    findings: List[Finding] = []
    techs: List[Technology] = []
    stats: Dict[str, Any] = {}

    doc: Dict[str, Any]
    if data.strip().startswith("["):
        docs = json.loads(data)
        doc = docs[0] if isinstance(docs, list) and docs else {}
    elif data.strip().startswith("{"):
        doc = json.loads(data)
    else:
        return ParsedResult(summary="WPScan output not JSON", stats={"parse_error": True})

    if doc.get("scan_aborted"):
        reason = str(doc.get("scan_aborted")).strip() or "scan aborted by WPScan"
        return ParsedResult(
            summary=f"WPScan aborted: {reason}",
            stats={"scan_aborted": reason, "aborted": True},
            extra={"state": "failed", "error": reason},
        )

    if doc.get("version"):
        stats["wpscan_version"] = doc["version"]
    if doc.get("start_time"):
        stats["start_time"] = doc["start_time"]

    # ---- WordPress core version
    wpv = doc.get("version") if isinstance(doc.get("version"), dict) else None
    if isinstance(doc.get("version"), dict):
        ver = wpv.get("number")
        if ver:
            techs.append(Technology("WordPress", version=ver, category="cms",
                                    confidence="confirmed", source="wpscan"))
            core_vulns = wpv.get("vulnerabilities") or []
            if core_vulns:
                for vuln in core_vulns:
                    finding = _vuln_finding(vuln, component="WordPress core",
                                            component_type="wordpress",
                                            installed=ver, url=scan_url)
                    if finding is not None:
                        findings.append(finding)
            else:
                _version_finding(findings, "WordPress core", ver, wpv, scan_url)

    # ---- plugins
    plugins = doc.get("plugins") or {}
    stats["plugins"] = len(plugins)
    for slug, p in plugins.items():
        if not isinstance(p, dict) or not is_real_component(slug):
            continue
        ver = _version_str(p.get("version") or p.get("latest_version"))
        techs.append(Technology(slug, version=ver, category="plugin",
                                confidence="confirmed", source="wpscan"))
        for vuln in (p.get("vulnerabilities") or []):
            finding = _vuln_finding(vuln, component=slug, component_type="plugin",
                                    installed=ver, url=scan_url)
            if finding is not None:
                findings.append(finding)

    # ---- themes
    themes = doc.get("themes") or {}
    stats["themes"] = len(themes)
    for slug, t in themes.items():
        if not isinstance(t, dict) or not is_real_component(slug):
            continue
        ver = _version_str(t.get("version") or t.get("latest_version"))
        techs.append(Technology(slug, version=ver, category="theme",
                                confidence="confirmed", source="wpscan"))
        for vuln in (t.get("vulnerabilities") or []):
            finding = _vuln_finding(vuln, component=slug, component_type="theme",
                                    installed=ver, url=scan_url)
            if finding is not None:
                findings.append(finding)

    # ---- active theme (main_theme) not always listed under "themes"
    main_theme = doc.get("main_theme") if isinstance(doc.get("main_theme"), dict) else None
    if main_theme:
        slug = main_theme.get("slug") or "main_theme"
        if is_real_component(slug):
            ver = _version_str(main_theme.get("version") or main_theme.get("latest_version"))
            if slug not in [t.name for t in techs]:
                techs.append(Technology(slug, version=ver, category="theme",
                                        confidence="confirmed", source="wpscan"))
            for vuln in (main_theme.get("vulnerabilities") or []):
                finding = _vuln_finding(vuln, component=slug, component_type="theme",
                                        installed=ver, url=scan_url)
                if finding is not None:
                    findings.append(finding)

    # ---- users
    users = doc.get("users") or []
    stats["users"] = len(users)
    for u in users:
        username = u.get("username") or u.get("login") if isinstance(u, dict) else None
        if isinstance(u, dict) and username:
            findings.append(Finding(
                title=f"WordPress user discovered: {username}",
                description=f"WPScan enumerated the username '{username}' "
                            "(id={u.get('id', '?')}).",
                severity=Severity.MEDIUM, confidence=Confidence.CONFIRMED,
                status=FindingStatus.VERIFIED, category="user-enumeration",
                component="WordPress", url=scan_url,
                evidence=[Evidence(type="snippet", description="enumerated user",
                                   body_snippet=username)]))

    # ---- interesting findings
    interesting = doc.get("interesting_findings") or []
    stats["interesting_findings"] = len(interesting)
    for it in interesting:
        if not isinstance(it, dict):
            continue
        url = it.get("url") or scan_url
        if "xmlrpc" in str(it.get("type", "")).lower() or "xmlrpc" in url.lower():
            findings.append(Finding(
                title="XML-RPC enabled (WPScan)",
                description=str(it.get("to_s") or "XML-RPC endpoint detected by WPScan."),
                severity=Severity.MEDIUM, confidence=Confidence.CONFIRMED,
                status=FindingStatus.VERIFIED, category="exposure",
                component="WordPress", url=url,
                evidence=[Evidence(type="snippet", description="wpscan interesting finding",
                                   body_snippet=str(it.get("to_s") or "")[:300])]))
        elif it.get("found_by") == "Direct Access":
            findings.append(Finding(
                title=str(it.get("to_s") or "Interesting finding"),
                description=str(it.get("to_s") or "") + " (" + str(it.get("type", "")) + ")",
                severity=Severity.INFO, confidence=Confidence.CONFIRMED,
                status=FindingStatus.VERIFIED, category="information-disclosure",
                component="WordPress", url=url,
                evidence=[Evidence(type="snippet", description="wpscan finding",
                                   body_snippet=str(it.get("to_s") or "")[:300])]))

    # ---- config backups / db exports
    for kind in ("config_backups", "db_exports"):
        entries = doc.get(kind) or []
        for e in entries:
            if isinstance(e, dict) and e.get("url"):
                findings.append(Finding(
                    title=f"{'Configuration backup' if kind == 'config_backups' else 'Database export'} exposed",
                    description=f"WPScan found a {'config backup' if kind == 'config_backups' else 'database export'} at {e['url']}.",
                    severity=Severity.CRITICAL, confidence=Confidence.CONFIRMED,
                    status=FindingStatus.VERIFIED, category="config-exposure",
                    component="WordPress", url=e["url"],
                    evidence=[Evidence(type="snippet", description="location", body_snippet=e["url"])]))

    return ParsedResult(findings=findings, technologies=techs, stats=stats,
                        summary=(f"{len(findings)} findings, {len(techs)} technologies"))


def parse_wpscan_jsonl(data: str, scan_url: str = "") -> ParsedResult:
    findings: List[Finding] = []
    techs: List[Technology] = []
    stats: Dict[str, int] = {"line_count": 0}
    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        stats["line_count"] = stats.get("line_count", 0) + 1
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        _entry(entry, findings, techs, scan_url)
    return ParsedResult(findings=findings, technologies=techs, stats=stats,
                        summary=f"{len(findings)} findings from jsonl")


def _entry(entry: Dict[str, Any], findings: List[Finding], techs: List[Technology],
           scan_url: str) -> None:
    if "plugins" in entry:
        for slug, p in (entry.get("plugins") or {}).items():
            if not isinstance(p, dict) or not is_real_component(slug):
                continue
            ver = _version_str(p.get("version") or p.get("latest_version"))
            techs.append(Technology(slug, version=ver, category="plugin",
                                    confidence="confirmed", source="wpscan"))
            for vuln in (p.get("vulnerabilities") or []):
                finding = _vuln_finding(vuln, component=slug, component_type="plugin",
                                        installed=ver, url=scan_url)
                if finding is not None:
                    findings.append(finding)
    elif entry.get("type") == "user" and (entry.get("username") or entry.get("login")):
        findings.append(Finding(
            title=f"WordPress user discovered: {entry['username']}",
            description="User enumerated by WPScan.",
            severity=Severity.MEDIUM, confidence=Confidence.CONFIRMED,
            status=FindingStatus.VERIFIED, category="user-enumeration",
            component="WordPress", url=scan_url))
    elif entry.get("interesting_findings"):
        for it in entry.get("interesting_findings") or []:
            findings.append(Finding(
                title=str(it.get("to_s") or "Interesting finding"),
                description=str(it.get("to_s") or ""), severity=Severity.INFO,
                confidence=Confidence.CONFIRMED, category="information-disclosure",
                component="WordPress", url=it.get("url") or scan_url))


def _version_finding(findings: List[Finding], component: str, ver: str,
                     info: Dict[str, Any], url: str) -> None:
    refs = _refs(info)
    if refs:
        findings.append(Finding(
            title=f"{component} has known vulnerabilities (version {ver})",
            description=f"WPScan reports known vulnerabilities for {component} {ver}.",
            severity=Severity.HIGH, confidence=Confidence.MEDIUM,
            status=FindingStatus.SUSPECTED, category="known-vulnerabilities",
            component=component, installed_version=ver, url=url,             references=refs,
            cve=_cve_list(refs),
            evidence=[Evidence(type="snippet", description="wpscan version info",
                               body_snippet=str(info)[:300])]))


def _vuln_finding(vuln: Any, component: str, component_type: str,
                  installed: Optional[str], url: str) -> Optional[Finding]:
    if not is_real_component(component):
        return None
    if not isinstance(vuln, dict):
        return _fallback_vuln(vuln, component, component_type, installed, url)
    title = vuln.get("title") or f"Vulnerability in {component}"
    refs = _refs(vuln)
    cves = _cve_list(refs, vuln.get("cve"))
    fixed_version = vuln.get("fixed_in") or vuln.get("fixed_version") or vuln.get("fixed")
    affected_versions = vuln.get("affected_versions")
    applicability = version_is_affected(
        installed, fixed_version, affected_versions, title,
    )
    if applicability is False:
        return None
    installed_known = parse_version(installed) is not None
    cvss = _cvss(vuln)
    sev = _severity_from_cvss(cvss, vuln)
    description = str(vuln.get("description") or
                      f"{component} {installed or 'unknown version'} is affected by a vulnerability.")
    if not installed_known:
        description = clarify_unknown_installed(description)
    f = Finding(
        title=title,
        description=description,
        severity=sev,
        confidence=Confidence.MEDIUM if installed_known else Confidence.LOW,
        status=FindingStatus.SUSPECTED, category="known-vulnerabilities",
        component=component, component_type=component_type,
        installed_version=installed, fixed_version=fixed_version,
        affected_versions=affected_versions, cvss=cvss, url=url,
        references=[r for r in refs if r not in cves or True],
        cve=list(dict.fromkeys(cves)),
        evidence=[Evidence(type="snippet", description="wpscan vulnerability entry",
                           body_snippet=f"{title} | affected: {installed or 'unknown'}")],
    )
    if installed_known and not f.cve and not f.references:
        f.status = FindingStatus.DETECTED
        f.confidence = Confidence.LOW
    return f


def _fallback_vuln(vuln: Any, component: str, component_type: str,
                   installed: Optional[str], url: str) -> Optional[Finding]:
    if not is_real_component(component):
        return None
    installed_known = parse_version(installed) is not None
    description = f"WPScan reported a vulnerability affecting {component} {installed or 'unknown version'}."
    if not installed_known:
        description = clarify_unknown_installed(description)
    return Finding(
        title=f"Vulnerability reported for {component}",
        description=description,
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        status=FindingStatus.SUSPECTED if not installed_known else FindingStatus.DETECTED,
        category="known-vulnerabilities",
        component=component, component_type=component_type,
        installed_version=installed, url=url)


def _cvss(vuln: Dict[str, Any]) -> Optional[float]:
    c = vuln.get("cvss")
    if isinstance(c, dict):
        bs = c.get("base_score")
        vector = c.get("vector")
        try:
            score = float(bs)
        except (TypeError, ValueError):
            score = None
        if score is not None:
            if score > 0:
                return score
            if score == 0 and not vector:
                return None
        if vector:
            m = re.search(r"CVSS:3\.\d/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/"
                          r"C:[NLH]/I:[NLH]/A:[NLH]", str(vector))
            if m:
                computed = _cvss_base_from_vector(str(vector))
                return computed if computed > 0 else None
        return None
    if isinstance(c, (int, float)) and not isinstance(c, bool):
        try:
            score = float(c)
        except (TypeError, ValueError):
            return None
        return score if score > 0 else None
    return None


def _cvss_base_from_vector(vec: str) -> float:
    # approximate CVSS 3.1 base score
    import math
    AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    AC = {"L": 0.77, "H": 0.44}
    PR = {"N": 0.85, "L": 0.62, "H": 0.27}
    UI = {"N": 0.85, "R": 0.62}
    S = {"U": 0.0, "C": 0.0}
    C = I = A = {"H": 0.56, "L": 0.22, "N": 0.0}
    m = {}
    for part in vec.split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            m[k] = v
    try:
        iss = 1 - ((1 - C[m["C"]]) * (1 - I[m["I"]]) * (1 - A[m["A"]]))
        impact = 6.42 * iss if m["S"] == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        exploit = 8.22 * AV[m["AV"]] * AC[m["AC"]] * PR[m["PR"]] * UI[m["UI"]]
        if impact <= 0:
            return 0.0
        if m["S"] == "U":
            base = round(min(impact + exploit, 10), 1)
        else:
            base = round(min(1.08 * (impact + exploit), 10), 1)
        return base
    except KeyError:
        return 0.0


def _severity_from_cvss(cvss: Optional[float], vuln: Dict[str, Any]) -> Severity:
    if cvss is None:
        cvss = 0.0
    if cvss >= 9.0:
        s = "critical"
    elif cvss >= 7.0:
        s = "high"
    elif cvss >= 4.0:
        s = "medium"
    elif cvss > 0:
        s = "low"
    else:
        # fall back to WPScan's text severity if present
        raw = str(vuln.get("severity") or "")
        if "CVSS:3.0" in raw:
            s = _severity_from_vector(raw)
        else:
            low = raw.lower()
            if "crit" in low:
                s = "critical"
            elif "high" in low:
                s = "high"
            elif "medium" in low or "moderate" in low:
                s = "medium"
            elif "low" in low:
                s = "low"
            else:
                # known-vulnerability entry without severity data: default to
                # medium (status stays SUSPECTED - never "verified" by match)
                s = "medium"
    return Severity.from_value(s)


def _severity_from_vector(vec: str) -> str:
    v = vec.lower()
    if "av:n" in v:
        return "high"
    if "av:a" in v:
        return "medium"
    return "low"


def _refs(entry: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    refs = entry.get("references") or {}
    if isinstance(refs, dict):
        for k, v in refs.items():
            if isinstance(v, list):
                out.extend(str(x) for x in v)
            elif isinstance(v, str):
                out.append(v)
    return list(dict.fromkeys(out))
