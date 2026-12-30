"""Report generation: JSON, Markdown, HTML.

All three formats are generated from the same normalized data pulled from
the database, so the content is always consistent.
"""

from __future__ import annotations

import html
import json
import time
from datetime import datetime, timezone
from typing import Any, Dict, List

from ..storage.database import Database
from ..core.risk import risk_summary
from ..core.priority import PRIORITY_RULE_DESCRIPTION
from ..core.surface import build_dnsdumpster


def _security_score_data(engines: List[dict], findings: List[dict]) -> dict[str, Any]:
    scores = []
    source_statuses = []
    for engine in engines:
        stats = engine.get("stats") or {}
        for record in stats.get("external_security_scores", []):
            if not isinstance(record, dict):
                continue
            metadata = record.get("metadata") or {}
            item_status_counts = metadata.get("item_status_counts") or {}
            summary = ", ".join(
                f"{status}: {count}"
                for status, count in sorted(item_status_counts.items())
            )
            scores.append({
                "source": record.get("source"),
                "domain": record.get("domain"),
                "reference_only": True,
                "metric": metadata.get("metric") or "site_security_score",
                "value": record.get("value"),
                "summary": summary,
                "grade": metadata.get("grade"),
                "score": metadata.get("score"),
                "status": metadata.get("status") or "available",
                "scanned_at": metadata.get("scanned_at") or record.get("last_seen")
                or record.get("fetched_at"),
                "details_url": metadata.get("details_url"),
                "cache_hit": bool(record.get("cache_hit")),
            })
        source_statuses.extend(
            row for row in stats.get("external_security_score_sources", [])
            if isinstance(row, dict)
        )

    local_header_states = [
        (finding.get("extra") or {}).get("header_state")
        for finding in findings
        if finding.get("category") == "security-header"
        and (finding.get("extra") or {}).get("header")
    ]
    state_counts: dict[str, int] = {}
    for value in local_header_states:
        state = str(value or "unknown")
        state_counts[state] = state_counts.get(state, 0) + 1
    return {
        "scores": scores,
        "sources": source_statuses,
        "local_header_findings": len(local_header_states),
        "local_header_state_counts": state_counts,
    }


def build_report(scan_id: str, db: Database) -> Dict[str, Any]:
    scan = db.get_scan(scan_id) or {}
    target = db.get_target(scan_id) or {}
    engines = db.get_engine_results(scan_id)
    findings = db.list_findings(scan_id)
    techs = db.list_technologies(scan_id)
    endpoints = db.list_endpoints(scan_id)
    logs = db.list_logs(scan_id, limit=2000)
    risk = risk_summary(findings)
    priority_counts = _priority_counts(findings)
    risk = _coherent_risk(risk, priority_counts)
    wordpress_version = _wordpress_version(techs, target)
    plugins, themes = _collect_plugins_themes(techs, findings)
    engine_finding_counts = _engine_finding_counts(findings)
    architecture = build_dnsdumpster(scan_id, db) if target.get("host") else {}
    security_score_data = _security_score_data(engines, findings)
    # The dedicated report section is the sole presentation of score records;
    # keep the rest of each engine's operational statistics intact.
    report_engines = []
    for engine in engines:
        row = dict(engine)
        stats = dict(row.get("stats") or {})
        stats.pop("external_security_scores", None)
        stats.pop("external_security_score_sources", None)
        row["stats"] = stats
        row["findings"] = engine_finding_counts.get(row.get("engine"), 0)
        report_engines.append(row)
    return {
        "report_version": "2.0",
        "generated_at": time.time(),
        "generated_at_iso": datetime.now(timezone.utc).isoformat(),
        "tool": "WP Sentinel Pro by Pentware",
        "tool_version": "2.0.0",
        "scan": scan,
        "target": target,
        "config": scan.get("config") or {},
        "engines": report_engines,
        "external_security_scores": security_score_data["scores"],
        "external_security_scores_reference_only": True,
        "external_security_score_sources": security_score_data["sources"],
        "local_security_header_findings": security_score_data["local_header_findings"],
        "local_security_header_state_counts": security_score_data["local_header_state_counts"],
        "priority_rule": PRIORITY_RULE_DESCRIPTION,
        "priority_counts": priority_counts,
        "wordpress_version": wordpress_version,
        "technologies": techs,
        "plugins": plugins,
        "themes": themes,
        "architecture": architecture,
        "endpoints": endpoints,
        # Database.list_findings is the single ordering source: persisted
        # priority_score DESC, then the documented stable tie-breakers.
        "findings": findings,
        "risk": risk,
        "confirmed": [f for f in findings if f.get("verified")
                      or f["status"] in ("verified", "exploitable", "confirmed")],
        "suspected": [f for f in findings if f["status"] in ("suspected", "likely")],
        "likely": [f for f in findings if f["status"] == "likely"],
        "logs": logs,
    }


# ---------------------------------------------------------------- JSON
def render_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2, default=str)


# ------------------------------------------------------------ Markdown
def render_markdown(report: Dict[str, Any]) -> str:
    s = report["scan"]
    t = report["target"] or {}
    r = report["risk"]
    lines = [
        f"# WP Sentinel Pro by Pentware - Security Report",
        "",
        f"- **Target**: {s.get('target', '?')}",
        f"- **Profile**: {s.get('profile', '?')}",
        f"- **Status**: {s.get('status', '?')}",
        f"- **Generated**: {report['generated_at_iso']}",
        f"- **Risk level**: **{r.get('label', 'Info')}**",
        f"- **Priority rule**: {report['priority_rule']}",
        "",
        "## Executive Summary",
        "",
        f"The scan of `{s.get('target', '?')}` (profile `{s.get('profile', '?')}`) "
        f"completed with status **{s.get('status', '?')}**. "
        f"**{r['counts']['critical']}** critical, **{r['counts']['high']}** high, "
        f"**{r['counts']['medium']}** medium, **{r['counts']['low']}** low and "
        f"**{r['counts']['info']}** informational findings.",
        "",
        "## Scan Configuration",
        "",
        "```json",
        json.dumps(report["config"], indent=2, default=str),
        "```",
        "",
        "## Technology Stack",
        "",
    ]
    if report["technologies"]:
        lines.append("| Technology | Version | Category | Confidence | Source |")
        lines.append("|---|---|---|---|---|")
        for x in report["technologies"]:
            lines.append(f"| {x['name']} | {x.get('version') or '-'} | {x['category']} "
                         f"| {x.get('confidence')} | {x.get('source')} |")
    else:
        lines.append("_No technologies identified._")
    lines += ["", "## Plugins"]
    lines.append("")
    if report["plugins"]:
        lines.append("| Plugin | Version |")
        lines.append("|---|---|")
        for p in report["plugins"]:
            lines.append(f"| {p['name']} | {p.get('version') or '-'} |")
    else:
        lines.append("_No plugins identified._")
    lines += ["", "## Themes"]
    lines.append("")
    if report["themes"]:
        lines.append("| Theme | Version |")
        lines.append("|---|---|")
        for th in report["themes"]:
            lines.append(f"| {th['name']} | {th.get('version') or '-'} |")
    else:
        lines.append("_No themes identified._")

    lines += ["", "## External security scoring (reference only; not findings)", ""]
    lines.append(
        "Provider scores below are reference data only; they do not create findings, "
        "change priority, or affect the risk score. Local header findings remain listed separately."
    )
    lines.append("")
    local_header_counts = report.get("local_security_header_state_counts") or {}
    local_header_total = report.get("local_security_header_findings", 0)
    if local_header_total:
        local_summary = ", ".join(
            f"{_markdown_cell(state)}: {count}"
            for state, count in sorted(local_header_counts.items())
        )
        lines.append(
            f"**Local evaluator:** {local_header_total} security-header finding(s) "
            f"({local_summary}); see Findings for details."
        )
        lines.append("")

    external_scores = report.get("external_security_scores") or []
    if external_scores:
        lines.append("**External provider results**")
        lines.append("")
        lines.append("| Source | Metric | Grade / score | Status | Scanned at | Summary | Details |")
        lines.append("|---|---|---|---|---|---|---|")
        for row in external_scores:
            details = row.get("details_url") or "-"
            grade_score = _score_label(row)
            lines.append(
                f"| {_markdown_cell(row.get('source'))} | {_markdown_cell(row.get('metric'))} | "
                f"{_markdown_cell(grade_score)} | {_markdown_cell(row.get('status'))} | "
                f"{_markdown_cell(row.get('scanned_at'))} | {_markdown_cell(row.get('summary'))} | "
                f"{_markdown_cell(details)} |"
            )
        lines.append("")
    else:
        lines.append("_No external security scores were returned._")
        lines.append("")

    unavailable_sources = [
        row for row in (report.get("external_security_score_sources") or [])
        if row.get("status") != "ok"
    ]
    if unavailable_sources:
        lines.append("**External source availability**")
        lines.append("")
        for row in unavailable_sources:
            reason = f" — {row['reason']}" if row.get("reason") else ""
            lines.append(
                f"- {_markdown_cell(row.get('source'))}: "
                f"{_markdown_cell(row.get('status'))}{_markdown_cell(reason)}"
            )
        lines.append("")

    lines += ["", "## Findings", ""]
    if not report["findings"]:
        lines.append("_No findings._")
    for f in report["findings"]:
        sev = f["severity"].upper()
        extra = f.get("extra") or {}
        epss = extra.get("epss_score")
        kev = extra.get("kev") or {}
        lines.append(f"### [{sev}] {f['title']}")
        lines.append("")
        lines.append(f"- **Priority**: {f.get('priority_band', 'INFO')} "
                     f"(score {f.get('priority_score', 0)})")
        if kev.get("known_exploited"):
            lines.append("- **Priority rationale**: CISA KEV override — exploited in the wild")
        elif f.get("cve"):
            if epss is None or f.get("cvss") is None:
                lines.append(f"- **Priority rationale**: EPSS or CVSS missing; native severity fallback ({sev})")
            else:
                epss_text = f"{float(epss)*100:.2f}%" if epss is not None else "n/a"
                cvss_text = str(f.get("cvss")) if f.get("cvss") is not None else "n/a"
                lines.append(f"- **Priority inputs**: EPSS {epss_text}; CVSS {cvss_text}/10")
        else:
            lines.append(f"- **Priority rationale**: native severity fallback ({sev}; no CVE)")
        lines.append(f"- **Severity**: {sev}")
        lines.append(f"- **Confidence**: {f.get('confidence', 'low')}")
        lines.append(f"- **Status**: {f.get('status', 'detected')}")
        lines.append(f"- **Category**: {f.get('category', 'general')}")
        if f.get("cvss") is not None:
            lines.append(f"- **CVSS**: {f['cvss']}")
        ex = extra
        if ex.get("kev", {}).get("known_exploited"):
            kev = ex["kev"]
            lines.append(f"- **Exploited in the wild (CISA KEV)**: {kev.get('vendor')} "
                         f"{kev.get('product')} - remediation due {kev.get('due_date')} "
                         f"{'- ransomware' if kev.get('known_ransomware') else ''}")
        if isinstance(ex.get("epss_score"), (int, float)):
            lines.append(f"- **EPSS**: {ex['epss_score']*100:.2f}% exploitation "
                         f"probability (percentile {float(ex.get('epss_percentile') or 0)*100:.1f}%)")
        if f.get("component"):
            lines.append(f"- **Component**: {f['component']} ({f.get('component_type') or '?'}) "
                         f"{f.get('installed_version') or ''}")
        if f.get("fixed_version"):
            lines.append(f"- **Fixed version**: {f['fixed_version']}")
        if f.get("url"):
            lines.append(f"- **URL**: {f['url']}")
        if f.get("parameter"):
            lines.append(f"- **Parameter**: {f['parameter']}")
        lines.append(f"- **Description**: {f.get('description') or '-'}")
        if f.get("impact"):
            lines.append(f"- **Impact**: {f['impact']}")
        if f.get("remediation"):
            lines.append(f"- **Remediation**: {f['remediation']}")
        if f.get("cve"):
            lines.append(f"- **CVE**: {', '.join(f['cve'])}")
        if f.get("references"):
            lines.append("- **References**:")
            for ref in f["references"]:
                lines.append(f"  - {ref}")
        if f.get("source_engines"):
            lines.append(f"- **Sources**: {', '.join(f['source_engines'])}")
        if f.get("evidence"):
            lines.append("- **Evidence**:")
            for e in f["evidence"]:
                snip = (e.get("body_snippet") or e.get("description") or "").replace("\n", " ")
                lines.append(f"  - [{e.get('type')}] {snip[:250]}")
        lines.append("")
    lines += ["", "## Engine Statistics", ""]
    lines.append("| Engine | State | Duration (s) | Findings | Summary |")
    lines.append("|---|---|---|---|---|")
    for e in report["engines"]:
        lines.append(f"| {e['engine']} | {e['state']} | {e.get('duration') or '-'} "
                     f"| {e.get('findings', 0)} | {(e.get('summary') or '')[:60]} |")
    lines += ["", "## Remediation", ""]
    lines.append("Prioritize fixing confirmed high/critical findings first; verify "
                 "suspected findings manually; keep plugins/themes/core up to date; "
                 "disable XML-RPC and user enumeration if not needed.")
    return "\n".join(lines)


def _markdown_cell(value: Any) -> str:
    if value is None or value == "":
        return "-"
    text = str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").replace("`", "\\`")


def _score_label(row: dict[str, Any]) -> str:
    grade = row.get("grade")
    score = row.get("score")
    if grade is not None and score is not None:
        return f"{grade} ({score})"
    if grade is not None:
        return str(grade)
    if score is not None:
        return str(score)
    return str(row.get("value") or "no score")


# ---------------------------------------------------------------- HTML
_PRIORITY_BANDS = ("critical", "high", "medium", "low", "info")


def _priority_counts(findings: List[dict]) -> Dict[str, int]:
    counts = {band: 0 for band in _PRIORITY_BANDS}
    for f in findings:
        band = str(f.get("priority_band") or "INFO").strip().lower()
        if band not in counts:
            band = "info"
        counts[band] += 1
    return counts


def _wordpress_version(technologies: List[dict], target: dict) -> str:
    fp = target.get("fingerprint") if isinstance(target, dict) else None
    if isinstance(fp, dict) and fp.get("wp_version"):
        return str(fp["wp_version"])
    for t in technologies:
        if str(t.get("name") or "").strip().lower() == "wordpress" and t.get("version"):
            return str(t["version"])
    return "not detected"


def _collect_plugins_themes(technologies: List[dict], findings: List[dict]):
    out = {"plugin": {}, "theme": {}}

    def add(kind: str, name: Any, version: Any, source: str) -> None:
        name_s = str(name or "").strip()
        if not name_s:
            return
        key = name_s.lower()
        item = out[kind].setdefault(key, {
            "name": name_s, "version": "", "category": kind, "source": source or "",
        })
        if version and not item["version"]:
            item["version"] = str(version)
        if source and source not in str(item["source"]).split(","):
            item["source"] = f"{item['source']},{source}" if item["source"] else source

    for t in technologies:
        kind = str(t.get("category") or "").lower()
        if kind in out:
            add(kind, t.get("name"), t.get("version"), str(t.get("source") or ""))

    for f in findings:
        kind = str(f.get("component_type") or "").lower()
        if kind in out and f.get("component"):
            add(kind, f.get("component"), f.get("installed_version"), "engine")
        title = str(f.get("title") or "")
        cat = str(f.get("category") or "").lower()
        if cat in ("fingerprint-web-technology", "fingerprint-web-application-framework") \
                or title.startswith("Fingerprint web technology:"):
            raw_desc = f.get("description") or ""
            try:
                data = json.loads(raw_desc)
            except (TypeError, ValueError):
                continue
            name = data.get("name")
            versions = data.get("versions") or []
            version = versions[0] if isinstance(versions, list) and versions else ""
            cats = " ".join(data.get("categories") or []).lower()
            if "plugin" in cats:
                add("plugin", name, version, "wapiti")
            elif "theme" in cats:
                add("theme", name, version, "wapiti")

    return (
        sorted(out["plugin"].values(), key=lambda x: x["name"].lower()),
        sorted(out["theme"].values(), key=lambda x: x["name"].lower()),
    )


def _engine_finding_counts(findings: List[dict]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for f in findings:
        for src in f.get("source_engines") or []:
            src = str(src)
            counts[src] = counts.get(src, 0) + 1
            if ":" in src:
                base = src.split(":", 1)[0]
                counts[base] = counts.get(base, 0) + 1
    return counts


def _risk_rank(label: Any) -> int:
    return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(
        str(label or "").strip().lower(), 0)


def _coherent_risk(risk: Dict[str, Any], priority_counts: Dict[str, int]) -> Dict[str, Any]:
    r = dict(risk)
    highest = "Info"
    for band in _PRIORITY_BANDS:
        if priority_counts.get(band, 0) > 0:
            highest = band.capitalize()
            break
    current = str(r.get("label") or "Info")
    if _risk_rank(highest) > _risk_rank(current):
        r["label"] = highest
        if highest == "Critical":
            r["level"] = "high"
        elif highest == "High" and str(r.get("level", "")).lower() in ("low", "info", ""):
            r["level"] = "high"
        elif highest == "Medium" and str(r.get("level", "")).lower() in ("low", "info", ""):
            r["level"] = "medium"
    return r


def _scan_config_rows(scan: Dict[str, Any]) -> List[tuple[str, str]]:
    cfg = scan.get("config") or {}
    selected = cfg.get("selected") or []
    excluded = cfg.get("excluded") or []
    parts: List[str] = []
    if selected:
        parts.append("Seleccionados: " + ", ".join(str(x) for x in selected))
    if excluded:
        parts.append("Excluidos: " + ", ".join(str(x) for x in excluded))
    motors = "; ".join(parts) if parts else "Todos los del perfil"
    return [
        ("Perfil", str(scan.get("profile") or "-")),
        ("Autorización confirmada", "Sí" if cfg.get("authorized") is True else "No"),
        ("Modo Fleet", "Sí" if cfg.get("fleet") is True else "No"),
        ("Motores seleccionados/excluidos", motors),
    ]


def _fmt_decimal(value: Any, digits: int = 1) -> str:
    try:
        return f"{float(value):.{digits}f}".replace(".", ",")
    except (TypeError, ValueError):
        return str(value)


def _intel_summary(f: Dict[str, Any]) -> str:
    ex = f.get("extra") or {}
    parts: List[str] = []
    cves = [str(c) for c in (f.get("cve") or []) if str(c).strip()]
    if cves:
        parts.append(", ".join(cves))
    cvss = f.get("cvss")
    if isinstance(cvss, (int, float)) and not isinstance(cvss, bool):
        parts.append("CVSS " + _fmt_decimal(cvss, 1))
    epss = ex.get("epss_score")
    percentile = ex.get("epss_percentile")
    if epss is None and isinstance(f.get("epss"), dict):
        epss = f["epss"].get("score")
        percentile = percentile if percentile is not None else f["epss"].get("percentile")
    if isinstance(epss, (int, float)) and not isinstance(epss, bool):
        text = "EPSS " + _fmt_decimal(epss, 2)
        if isinstance(percentile, (int, float)) and not isinstance(percentile, bool):
            text += f" (percentil {round(float(percentile) * 100)})"
        parts.append(text)
    kev = ex.get("kev") or f.get("kev") or {}
    if isinstance(kev, dict) and kev.get("known_exploited"):
        parts.append("En CISA KEV")
    if ex.get("exploit_public") or ex.get("public_exploit") or ex.get("exploit_available") \
            or f.get("exploit_public"):
        parts.append("Exploit público")
    return " · ".join(parts)


def _evidence_text(f: Dict[str, Any]) -> str:
    parts: List[str] = []
    for e in f.get("evidence") or []:
        if not isinstance(e, dict):
            continue
        snippet = e.get("body_snippet") or e.get("description") or ""
        if snippet:
            parts.append(str(snippet))
    return "\n".join(parts)


def _evidence_cell(f: Dict[str, Any], esc) -> str:
    text = _evidence_text(f)
    if not text:
        return "-"
    preview, rest = text[:300], text[300:]
    body = f'<span class="ev-preview">{esc(preview)}</span>'
    if rest:
        body += f'<span class="ev-rest">{esc(rest)}</span>'
    return f'<details><summary>ver evidencia</summary><div class="ev">{body}</div></details>'


def _short_label(value: Any, maximum: int = 28) -> str:
    text = str(value or "")
    return text if len(text) <= maximum else text[:maximum - 1] + "…"


def _render_architecture_svg(arch: Dict[str, Any]) -> str:
    esc = html.escape
    rows = arch.get("hosts") or []
    root_host = str(arch.get("host") or "").strip()
    groups: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        host = str(row.get("host") or root_host or "target").strip()
        if not host:
            continue
        group = groups.setdefault(host, {"ips": set(), "rows": []})
        ip = str(row.get("ip") or "").strip()
        if ip:
            group["ips"].add(ip)
        group["rows"].append(row)
    if not groups:
        return '<p class="small">Sin datos de arquitectura.</p>'

    order = ([root_host] if root_host in groups else []) + \
            [h for h in sorted(groups) if h != root_host]
    networks: Dict[str, Dict[str, Any]] = {}
    ip_network: Dict[tuple[str, str], str] = {}
    rollup_networks = (arch.get("rollup") or {}).get("networks") or {}
    for host in order:
        group = groups[host]
        group["ips"] = sorted(group["ips"])
        for row in group["rows"]:
            ip = str(row.get("ip") or "").strip()
            key = str(row.get("asn") or row.get("asn_name") or "").strip()
            if key and ip:
                net_country = (row.get("asn_country")
                               or (rollup_networks.get(key) or {}).get("country")
                               or "")
                net = networks.setdefault(key, {
                    "asn": row.get("asn") or "", "name": row.get("asn_name") or "",
                    "country": net_country, "ips": set(),
                })
                net["ips"].add(ip)
                ip_network[(host, ip)] = key
    net_order = sorted(networks)

    W = 1100
    y = 40
    host_layout: Dict[str, float] = {}
    ip_layout: List[Dict[str, Any]] = []
    for host in order:
        ips = groups[host]["ips"]
        block_h = max(60, len(ips) * 42 + 12)
        if ips:
            for idx, ip in enumerate(ips):
                ip_layout.append({"host": host, "ip": ip, "y": y + 21 + idx * 42})
        host_layout[host] = y + block_h / 2
        y += block_h + 18
    network_layout: List[Dict[str, Any]] = []
    for idx, key in enumerate(net_order):
        network_layout.append({"key": key, "y": 54 + idx * 66, **networks[key]})
    H = max(y + 30, 54 + len(net_order) * 66 + 64, 340)
    target_y = sum(host_layout.values()) / len(host_layout) if host_layout else H / 2

    def node(cx: float, cy: float, w: float, h: float, label: str,
             detail: str, cls: str, kind: str) -> str:
        label_y = cy - 4 if detail else cy + 3
        return (
            f'<g class="arch-node {cls}" data-kind="{kind}" data-y="{cy:.1f}">'
            f'<rect x="{cx - w / 2:.1f}" y="{cy - h / 2:.1f}" width="{w}" height="{h}" rx="8"/>'
            f'<text x="{cx:.1f}" y="{label_y:.1f}" class="arch-label" fill="#E7ECEC" font-size="10">{esc(label)}</text>'
            + (f'<text x="{cx:.1f}" y="{cy + 12:.1f}" class="arch-detail" fill="#8BA8AA" font-size="9">{esc(detail)}</text>' if detail else "")
            + '</g>'
        )

    def link(x1: float, y1: float, x2: float, y2: float, cls: str = "") -> str:
        c = max(35, (x2 - x1) * 0.42)
        return (f'<path class="arch-link {cls}" fill="none" stroke="#3b4a52" stroke-width="1.2" '
                f'd="M {x1:.1f} {y1:.1f} C {x1 + c:.1f} {y1:.1f}, '
                f'{x2 - c:.1f} {y2:.1f}, {x2:.1f} {y2:.1f}"/>')

    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" '
           f'width="100%" role="img" aria-label="Arquitectura DNS IP ASN">',
           '<style>.arch-link{fill:none;stroke:#3b4a52;stroke-width:1.2;opacity:.75}'
           '.arch-node rect{fill:#15221f;stroke:#40836b;stroke-width:1.2}'
           '.arch-node.arch-target rect{fill:#142a21;stroke:#1fae6d;stroke-width:2}'
           '.arch-node.arch-network rect{fill:#182338;stroke:#6489bd}'
           '.arch-label{font:700 10px Arial,Helvetica,sans-serif;fill:#E7ECEC;text-anchor:middle}'
           '.arch-detail{font:9px Arial,Helvetica,sans-serif;fill:#8BA8AA;text-anchor:middle}'
           '.arch-caption{font:10px Arial,Helvetica,sans-serif;fill:#8BA8AA}</style>']
    for host, hy in host_layout.items():
        svg.append(link(180, target_y, 260, hy))
        for ipnode in [n for n in ip_layout if n["host"] == host]:
            svg.append(link(440, hy, 565, ipnode["y"]))
            net_key = ip_network.get((host, ipnode["ip"]))
            net_y = next((n["y"] for n in network_layout if n["key"] == net_key), None)
            if net_y is not None:
                svg.append(link(735, ipnode["y"], 820, net_y, "network"))
    svg.append(node(100, target_y, 160, 60, _short_label(root_host, 24), "TARGET", "arch-target", "target"))
    for host, hy in host_layout.items():
        svg.append(node(350, hy, 180, 46, _short_label(host, 27), "DNS / host", "arch-host", "host"))
    for ipnode in ip_layout:
        svg.append(node(650, ipnode["y"], 170, 36, _short_label(ipnode["ip"], 24), "", "arch-ip", "ip"))
    for net in network_layout:
        label = _short_label(net.get("asn") or net.get("name") or net["key"], 24)
        detail = " · ".join(x for x in (net.get("name"), net.get("country")) if x)
        svg.append(node(930, net["y"], 220, 50, label, _short_label(detail, 30), "arch-network", "network"))
    svg.append(f'<text x="20" y="{H - 14}" class="arch-caption" fill="#8BA8AA" font-size="10">DNS → IP → ASN</text>')
    svg.append('</svg>')
    return "".join(svg)


def _render_architecture(arch: Dict[str, Any], esc) -> str:
    if not arch:
        return '<h2>Arquitectura</h2><p class="small">Sin datos de arquitectura.</p>'
    rollup = arch.get("rollup") or {}
    countries = rollup.get("countries") or {}
    networks = rollup.get("networks") or {}
    country_rows = "".join(
        f"<tr><td>{esc(str(code))}</td><td>{int(count)}</td></tr>"
        for code, count in sorted(countries.items())
    ) or '<tr><td colspan="2">Sin datos</td></tr>'
    network_rows = "".join(
        "<tr>"
        f"<td>{esc(str(info.get('asn') or key))}</td>"
        f"<td>{esc(str(info.get('name') or '-'))}</td>"
        f"<td>{esc(str(info.get('country') or '-'))}</td>"
        f"<td>{int(info.get('count') or 0)}</td>"
        "</tr>"
        for key, info in sorted(networks.items(), key=lambda kv: str(kv[0]))
    ) or '<tr><td colspan="4">Sin datos</td></tr>'
    total_hosts = rollup.get("total_hosts") or sum(int(v) for v in countries.values())
    return (
        '<h2>Arquitectura</h2>'
        '<p class="small">Países / ubicaciones usa la geolocalización de cada IP. '
        'Hosting / ASN usa el país de registro del ASN (puede diferir de la ubicación del host). '
        f'Total de hosts: <b>{total_hosts}</b>.</p>'
        '<div class="arch-grid">'
        '<div><h3>Países / ubicaciones</h3>'
        '<table><tr><th>País (IP)</th><th>Hosts</th></tr>'
        f'{country_rows}</table></div>'
        '<div><h3>Hosting / ASN</h3>'
        '<table><tr><th>ASN</th><th>Proveedor</th><th>País (registro ASN)</th><th>Hosts</th></tr>'
        f'{network_rows}</table></div>'
        '</div>'
        '<h3>Grafo DNS → IP → ASN</h3>'
        f'<div class="arch-graph">{_render_architecture_svg(arch)}</div>'
    )


def render_html(report: Dict[str, Any]) -> str:
    s = report["scan"]
    t = report["target"] or {}
    r = report["risk"]
    counts = report.get("priority_counts") or _priority_counts(report["findings"])
    esc = html.escape

    findings_rows = []
    for f in report["findings"]:
        band = str(f.get("priority_band") or "INFO").strip().lower()
        if band not in _PRIORITY_BANDS:
            band = "info"
        priority = (
            f'<span class="badge badge-{esc(band)}">{esc(band.upper())}</span> '
            f'<b>{esc(str(f.get("priority_score", 0)))}</b>'
        )
        title = esc(f.get("title") or "")
        description = esc(str(f.get("description") or "")[:200])
        intel = _intel_summary(f)
        finding_cell = f'<b>{title}</b>'
        if description:
            finding_cell += f'<div class="fdesc">{description}</div>'
        if intel:
            finding_cell += f'<div class="intel">{esc(intel)}</div>'
        component = esc(f.get("component") or "-")
        if f.get("installed_version"):
            component += " " + esc(str(f.get("installed_version")))
        findings_rows.append(
            f'<tr class="sev-{esc(str(f.get("severity") or "info"))}">'
            f'<td>{priority}</td>'
            f'<td>{finding_cell}</td>'
            f'<td>{esc(f.get("status", "detected"))}</td>'
            f'<td>{esc(f.get("confidence", "low"))}</td>'
            f'<td>{component}</td>'
            f'<td class="ev-cell">{_evidence_cell(f, esc)}</td>'
            '</tr>'
        )
    findings_rows = "\n".join(findings_rows)

    plugins_rows = "".join(
        f'<tr><td>{esc(p["name"])}</td><td>{esc(p.get("version") or "-")}</td></tr>'
        for p in report["plugins"]) or "<tr><td colspan=2>None detected</td></tr>"
    themes_rows = "".join(
        f'<tr><td>{esc(th["name"])}</td><td>{esc(th.get("version") or "-")}</td></tr>'
        for th in report["themes"]) or "<tr><td colspan=2>None detected</td></tr>"
    tech_rows = "".join(
        f'<tr><td>{esc(x["name"])}</td><td>{esc(x.get("version") or "-")}</td>'
        f'<td>{esc(x["category"])}</td><td>{esc(str(x.get("confidence")))}</td>'
        f'<td>{esc(str(x.get("source")))}</td></tr>' for x in report["technologies"]) \
        or "<tr><td colspan=5>None detected</td></tr>"

    engine_rows = []
    for e in report["engines"]:
        duration = e.get("duration")
        duration_text = f"{float(duration):.1f}s" if isinstance(duration, (int, float)) else "-"
        state = str(e.get("state") or "")
        engine_rows.append(
            f'<tr><td>{esc(e["engine"])}</td><td><span class="st-{esc(state)}">{esc(state)}</span></td>'
            f'<td>{duration_text}</td><td>{int(e.get("findings") or 0)}</td>'
            f'<td>{esc(str(e.get("summary") or "")[:80])}</td></tr>'
        )
    engine_rows = "".join(engine_rows) or "<tr><td colspan=5>No engines ran</td></tr>"

    config_rows = "".join(
        f'<tr><th>{esc(label)}</th><td>{esc(value)}</td></tr>'
        for label, value in _scan_config_rows(s)
    )
    security_score_rows = "".join(
        "<tr>"
        f"<td>{esc(str(row.get('source') or '-'))}</td>"
        f"<td>{esc(str(row.get('metric') or '-'))}</td>"
        f"<td>{esc(_score_label(row))}</td>"
        f"<td>{esc(str(row.get('status') or 'available'))}</td>"
        f"<td>{esc(str(row.get('scanned_at') or '-'))}</td>"
        f"<td>{esc(str(row.get('summary') or '-'))}</td>"
        f"<td>{esc(str(row.get('details_url') or '-'))}</td>"
        "</tr>"
        for row in report.get("external_security_scores", [])
    ) or "<tr><td colspan=7>No external security scores were returned</td></tr>"
    local_header_counts = report.get("local_security_header_state_counts") or {}
    local_header_total = report.get("local_security_header_findings", 0)
    local_header_summary = ", ".join(
        f"{state}: {count}" for state, count in sorted(local_header_counts.items())
    )
    local_header_summary = (
        f"{local_header_total} security-header finding(s) ({esc(local_header_summary)}); "
        "see the Findings section for details."
        if local_header_total else "No local security-header findings."
    )
    unavailable_score_sources = "".join(
        f"<li>{esc(str(row.get('source') or '-'))}: {esc(str(row.get('status') or '-'))}"
        f"{(' — ' + esc(str(row['reason']))) if row.get('reason') else ''}</li>"
        for row in (report.get("external_security_score_sources") or [])
        if row.get("status") != "ok"
    )
    endpoint_rows = "".join(
        f"<tr><td>{esc(e['url'])}</td><td>{esc(e.get('method') or 'GET')}</td>"
        f"<td>{e.get('status_code') if e.get('status_code') is not None else '-'}</td>"
        f"<td>{esc(e.get('engine') or '')}</td></tr>" for e in report["endpoints"][:200]) \
        or "<tr><td colspan=4>None</td></tr>"
    architecture_html = _render_architecture(report.get("architecture") or {}, esc)
    wp_version = report.get("wordpress_version") or _wordpress_version(report["technologies"], t)
    now_iso = report["generated_at_iso"]

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WP Sentinel Pro by Pentware - Security Report - {esc(str(s.get('target', '')))}</title>
<style>
:root {{ --bg:#0A0D0E; --panel:#141C20; --panel2:#10161A; --line:#394349; --txt:#E7ECEC; --mut:#8BA8AA;
  --accent:#1FAE6D; --crit:#ff3b57; --high:#ff9f43; --med:#ffd166; --low:#4dd0e1; --info:#8BA8AA; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font:14px/1.55 Arial,Helvetica,sans-serif; background:var(--bg); color:var(--txt); }}
.wrap {{ max-width:1180px; margin:0 auto; padding:24px; }}
h1,h2,h3 {{ margin:0 0 12px; }}
h2 {{ border-bottom:1px solid var(--line); padding-bottom:8px; margin-top:36px; }}
header {{ background:linear-gradient(135deg,#10161A,#0A0D0E); padding:28px; border-radius:12px; border:1px solid var(--line); }}
header h1 {{ font-size:22px; }}
.meta {{ color:var(--mut); font-size:13px; margin-top:8px; }}
.cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin:20px 0; }}
.card {{ background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:16px; text-align:center; }}
.card .num {{ font-size:26px; font-weight:700; }}
.card .lbl {{ color:var(--mut); font-size:12px; text-transform:uppercase; letter-spacing:1px; }}
.num-crit {{ color:var(--crit); }} .num-high {{ color:var(--high); }} .num-med {{ color:var(--med); }}
.num-low {{ color:var(--low); }} .num-info {{ color:var(--info); }}
table {{ width:100%; border-collapse:collapse; background:var(--panel); border-radius:10px; overflow:hidden; margin:12px 0; }}
th,td {{ text-align:left; padding:10px 12px; border-bottom:1px solid var(--line); vertical-align:top; }}
th {{ background:#10161A; color:#C9D3D3; font-size:12px; text-transform:uppercase; letter-spacing:1px; }}
.badge {{ padding:2px 8px; border-radius:20px; font-size:11px; font-weight:700; color:#0A0D0E; }}
.badge-critical {{ background:var(--crit); }} .badge-high {{ background:var(--high); }}
.badge-medium {{ background:var(--med); }} .badge-low {{ background:var(--low); }}
.badge-info {{ background:var(--info); }}
.fdesc {{ color:var(--mut); font-size:12px; margin-top:4px; }}
.intel {{ color:var(--txt); font-size:12px; margin-top:5px; }}
.ev-cell {{ min-width:240px; max-width:420px; word-break:break-word; }}
.ev {{ background:#10161A; border-left:3px solid var(--accent); padding:6px 10px; margin:4px 0; font-size:12px; border-radius:4px; word-break:break-word; }}
.ev-rest {{ display:block; margin-top:4px; color:var(--mut); }}
details summary {{ cursor:pointer; color:var(--accent); }}
.arch-grid {{ display:grid; grid-template-columns:1fr 1.4fr; gap:16px; }}
.arch-graph {{ background:#10161a; border:1px solid var(--line); border-radius:8px; padding:8px; overflow-x:auto; }}
.st-completed {{ color:#1FAE6D; }} .st-running {{ color:#ffd166; }} .st-not_installed,.st-failed {{ color:var(--crit); }}
.st-partial {{ color:#ffd166; }} .st-skipped {{ color:var(--mut); }}
a {{ color:#1FAE6D; }}
code {{ background:#10161A; padding:1px 5px; border-radius:4px; }}
section {{ margin-top:8px; }}
</style>
</head>
<body>
<div class="wrap">
<header>
  <h1>WP Sentinel Pro by Pentware - Security Assessment Report</h1>
  <div class="meta">
    Target: <b>{esc(str(s.get('target', '?')))}</b> &middot; Profile: {esc(str(s.get('profile', '?')))}
    &middot; Status: {esc(str(s.get('status', '?')))} &middot; Generated: {esc(now_iso)}
  </div>
  <div class="meta">Authorized scope: <b>{esc(str(t.get('host') or '?'))}</b>
    &middot; IP: {esc(str(t.get('ip') or '-'))} &middot; WordPress: <b>{esc(wp_version)}</b></div>
</header>

<h2>Executive Summary</h2>
<p>Scan of <b>{esc(str(s.get('target', '?')))}</b> with profile <b>{esc(str(s.get('profile', '?')))}</b>
completed with status <b>{esc(str(s.get('status', '?')))}</b>. Overall risk:
<b>{esc(str(r.get('label')))}</b>.</p>
<div class="cards">
  <div class="card"><div class="num num-crit" id="count-critical">{counts['critical']}</div><div class="lbl">Critical</div></div>
  <div class="card"><div class="num num-high" id="count-high">{counts['high']}</div><div class="lbl">High</div></div>
  <div class="card"><div class="num num-med" id="count-medium">{counts['medium']}</div><div class="lbl">Medium</div></div>
  <div class="card"><div class="num num-low" id="count-low">{counts['low']}</div><div class="lbl">Low</div></div>
  <div class="card"><div class="num num-info" id="count-info">{counts['info']}</div><div class="lbl">Info</div></div>
  <div class="card"><div class="num" id="count-total">{len(report['findings'])}</div><div class="lbl">Total</div></div>
</div>

<h2>Scan Configuration</h2>
<table class="config-table">{config_rows}</table>

<h2>Technology Stack</h2>
<table><tr><th>Technology</th><th>Version</th><th>Category</th><th>Confidence</th><th>Source</th></tr>
{tech_rows}</table>

<h2>Plugins</h2>
<table><tr><th>Plugin</th><th>Version</th></tr>{plugins_rows}</table>

<h2>Themes</h2>
<table><tr><th>Theme</th><th>Version</th></tr>{themes_rows}</table>

{architecture_html}

<section id="external-security-scores">
<h2>External security scoring (reference only; not findings)</h2>
<p>Provider scores are reference data only. They do not create findings, change priority, or affect the risk score. Local header findings are listed separately.</p>
<p><b>Local evaluator:</b> {local_header_summary}</p>
<h3>External provider results</h3>
<table><tr><th>Source</th><th>Metric</th><th>Grade / score</th><th>Status</th><th>Scanned at</th><th>Summary</th><th>Details</th></tr>{security_score_rows}</table>
{f'<h3>External source availability</h3><ul>{unavailable_score_sources}</ul>' if unavailable_score_sources else ''}
</section>

<h2>Vulnerabilities ({len(report['findings'])})</h2>
<p>{esc(report['priority_rule'])}</p>
<table class="findings-table">
<tr><th>PRIORIDAD</th><th>HALLAZGO</th><th>ESTADO</th><th>CONFIANZA</th><th>COMPONENTE</th><th>EVIDENCIA</th></tr>
{findings_rows}
</table>

<h2>Confirmed Vulnerabilities ({len(report['confirmed'])})</h2>
<ul>{''.join(f"<li>{esc(str(f['severity']).upper())} - {esc(str(f['title']))}</li>" for f in report['confirmed']) or '<li>None</li>'}</ul>

<h2>Potential (suspected) Vulnerabilities ({len(report['suspected'])})</h2>
<ul>{''.join(f"<li>{esc(str(f['severity']).upper())} - {esc(str(f['title']))}</li>" for f in report['suspected']) or '<li>None</li>'}</ul>

<h2>Endpoints ({len(report['endpoints'])})</h2>
<table><tr><th>URL</th><th>Method</th><th>Status</th><th>Engine</th></tr>{endpoint_rows}</table>

<h2>Engine Statistics</h2>
<table><tr><th>Engine</th><th>State</th><th>Duration (s)</th><th>Findings</th><th>Summary</th></tr>
{engine_rows}</table>

<h2>Remediation</h2>
<ul>
<li>Prioritize <b>confirmed</b> high/critical findings first.</li>
<li>Manually verify suspected (version-based) findings before acting on them.</li>
<li>Update WordPress core, plugins and themes to the latest patched versions.</li>
<li>Disable XML-RPC and user enumeration unless required.</li>
<li>Add missing security headers and restrict CORS origins.</li>
<li>Remove exposed backup/config files and debug logs.</li>
</ul>

<h2>References</h2>
<ul>
<li><a href="https://wpscan.com">WPScan</a> vulnerability database</li>
<li><a href="https://patchstack.com/database">Patchstack Database</a></li>
<li><a href="https://nvd.nist.gov">NVD</a></li>
</ul>

<p style="color:var(--mut); margin-top:30px; font-size:12px">
Generated by <b>WP Sentinel Pro by Pentware</b> - this report is for authorized testing only.</p>
</div>
</body>
</html>
"""


def write_reports(scan_id: str, db: Database, fmt: List[str] | None = None) -> Dict[str, str]:
    from ..config import get_config
    fmt = fmt or ["html", "json", "md"]
    report = build_report(scan_id, db)
    out_dir = get_config().reports_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    base = f"wpsentinel-{scan_id[:8]}-{int(time.time())}"
    paths: Dict[str, str] = {}
    if "html" in fmt:
        p = out_dir / f"{base}.html"
        p.write_text(render_html(report), encoding="utf-8")
        paths["html"] = str(p)
    if "json" in fmt:
        p = out_dir / f"{base}.json"
        p.write_text(render_json(report), encoding="utf-8")
        paths["json"] = str(p)
    if "md" in fmt:
        p = out_dir / f"{base}.md"
        p.write_text(render_markdown(report), encoding="utf-8")
        paths["md"] = str(p)
    if "sarif" in fmt:
        from .sarif import render_sarif
        p = out_dir / f"{base}.sarif.json"
        p.write_text(render_sarif(scan_id, db), encoding="utf-8")
        paths["sarif"] = str(p)
    if "osv" in fmt:
        from .osv import render_osv
        p = out_dir / f"{base}.osv.json"
        p.write_text(render_osv(scan_id, db), encoding="utf-8")
        paths["osv"] = str(p)
    return paths
