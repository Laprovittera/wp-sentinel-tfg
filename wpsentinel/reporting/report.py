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
        "technologies": techs,
        "plugins": [t for t in techs if t["category"] == "plugin"],
        "themes": [t for t in techs if t["category"] == "theme"],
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
        f"- **Risk level**: **{r.get('label', 'Info')}** (score {r.get('score', 0)})",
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
def render_html(report: Dict[str, Any]) -> str:
    s = report["scan"]
    t = report["target"] or {}
    r = report["risk"]
    counts = r["counts"]
    esc = html.escape

    findings_rows = []
    for f in report["findings"]:
        sev = f["severity"]
        evidence = ""
        for e in f.get("evidence", [])[:3]:
            snip = esc((e.get("body_snippet") or e.get("description") or "")[:300])
            evidence += f'<div class="ev"><b>{esc(e.get("type", ""))}:</b> {snip}</div>'
        cves = ", ".join(f"<a href='https://nvd.nist.gov/vuln/detail/{esc(c)}'>{esc(c)}</a>"
                         for c in f.get("cve", [])) or "-"
        ex = f.get("extra") or {}
        kev = ex.get("kev") or {}
        epss = ex.get("epss_score")
        if kev.get("known_exploited"):
            priority_reason = "CISA KEV: exploited in the wild"
        elif f.get("cve") and (epss is None or f.get("cvss") is None):
            priority_reason = f"EPSS or CVSS missing; severity fallback ({sev})"
        elif f.get("cve"):
            epss_text = f"{float(epss)*100:.2f}%" if epss is not None else "n/a"
            cvss_text = str(f.get("cvss")) if f.get("cvss") is not None else "n/a"
            priority_reason = f"EPSS {epss_text}; CVSS {cvss_text}/10"
        else:
            priority_reason = f"Severity fallback ({sev}; no CVE)"
        priority = (f"<span class='badge badge-{esc(str(f.get('priority_band', 'INFO')).lower())}'>"
                    f"{esc(f.get('priority_band', 'INFO'))}</span> "
                    f"<b>{f.get('priority_score', 0)}</b>"
                    f"<div class='fdesc'>{esc(priority_reason)}</div>")
        ex_badges = []
        if ex.get("kev", {}).get("known_exploited"):
            ex_badges.append("<span class='badge badge-critical' title='CISA KEV: exploited in the wild'>KEV</span>")
        if isinstance(ex.get("epss_score"), (int, float)):
            cls = "badge-high" if ex["epss_score"] >= 0.5 else \
                  "badge-medium" if ex["epss_score"] >= 0.03 else "badge-info"
            ex_badges.append(f"<span class='{cls}' title='EPSS percentile "
                             f"{float(ex.get('epss_percentile') or 0)*100:.1f}%'>EPSS "
                             f"{ex['epss_score']*100:.1f}%</span>")
        exploit = " ".join(ex_badges) or "-"
        findings_rows.append(f"""
        <tr class="sev-{sev}">
          <td>{priority}</td>
          <td><span class="badge badge-{sev}">{sev.upper()}</span></td>
          <td><b>{esc(f['title'])}</b><div class="fdesc">{esc(f.get('description') or '')[:200]}</div></td>
          <td>{esc(f.get('status', 'detected'))}</td>
          <td>{esc(f.get('confidence', 'low'))}</td>
          <td>{esc(f.get('component') or '-')} {esc(f.get('installed_version') or '')}</td>
          <td>{cves}</td>
          <td>{exploit}</td>
          <td>{evidence}</td>
          <td>{f.get('cvss') if f.get('cvss') is not None else '-'}</td>
        </tr>""")

    plugins_rows = "".join(
        f"<tr><td>{esc(p['name'])}</td><td>{esc(p.get('version') or '-')}</td></tr>"
        for p in report["plugins"]) or "<tr><td colspan=2>None detected</td></tr>"
    themes_rows = "".join(
        f"<tr><td>{esc(th['name'])}</td><td>{esc(th.get('version') or '-')}</td></tr>"
        for th in report["themes"]) or "<tr><td colspan=2>None detected</td></tr>"
    tech_rows = "".join(
        f"<tr><td>{esc(x['name'])}</td><td>{esc(x.get('version') or '-')}</td>"
        f"<td>{esc(x['category'])}</td><td>{esc(x.get('confidence'))}</td>"
        f"<td>{esc(x.get('source'))}</td></tr>" for x in report["technologies"]) \
        or "<tr><td colspan=5>None detected</td></tr>"
    engine_rows = "".join(
        f"<tr><td>{esc(e['engine'])}</td><td><span class='st-{esc(e['state'])}'>{esc(e['state'])}</span></td>"
        f"<td>{e.get('duration') if e.get('duration') is not None else '-'}</td>"
        f"<td>{e.get('findings', 0)}</td>"
        f"<td>{esc(e.get('summary') or '')[:80]}</td></tr>" for e in report["engines"]) \
        or "<tr><td colspan=5>No engines ran</td></tr>"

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

    now_iso = report["generated_at_iso"]
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WP Sentinel Pro by Pentware - Security Report - {esc(s.get('target', ''))}</title>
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
.ev {{ background:#10161A; border-left:3px solid var(--accent); padding:6px 10px; margin:4px 0; font-size:12px; border-radius:4px; word-break:break-all; }}
.st-completed {{ color:#1FAE6D; }} .st-running {{ color:#ffd166; }} .st-not_installed,.st-failed {{ color:var(--crit); }}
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
    Target: <b>{esc(s.get('target', '?'))}</b> &middot; Profile: {esc(s.get('profile', '?'))}
    &middot; Status: {esc(s.get('status', '?'))} &middot; Generated: {now_iso}
  </div>
  <div class="meta">Authorized scope: <b>{esc(t.get('host') or '?')}</b>
    &middot; IP: {esc(t.get('ip') or '-')} &middot; WordPress: {esc(str(t.get('is_wordpress')))}</div>
</header>

<h2>Executive Summary</h2>
<p>Scan of <b>{esc(s.get('target', '?'))}</b> with profile <b>{esc(s.get('profile', '?'))}</b>
completed with status <b>{esc(s.get('status', '?'))}</b>. Overall risk:
<b>{esc(r.get('label'))}</b> (score {r.get('score')}).</p>
<div class="cards">
  <div class="card"><div class="num num-crit">{counts['critical']}</div><div class="lbl">Critical</div></div>
  <div class="card"><div class="num num-high">{counts['high']}</div><div class="lbl">High</div></div>
  <div class="card"><div class="num num-med">{counts['medium']}</div><div class="lbl">Medium</div></div>
  <div class="card"><div class="num num-low">{counts['low']}</div><div class="lbl">Low</div></div>
  <div class="card"><div class="num num-info">{counts['info']}</div><div class="lbl">Info</div></div>
  <div class="card"><div class="num">{len(report['findings'])}</div><div class="lbl">Total</div></div>
</div>

<h2>Scan Configuration</h2>
<pre><code>{esc(json.dumps(report['config'], indent=2, default=str))}</code></pre>

<h2>Technology Stack</h2>
<table><tr><th>Technology</th><th>Version</th><th>Category</th><th>Confidence</th><th>Source</th></tr>
{tech_rows}</table>

<h2>Plugins</h2>
<table><tr><th>Plugin</th><th>Version</th></tr>{plugins_rows}</table>

<h2>Themes</h2>
<table><tr><th>Theme</th><th>Version</th></tr>{themes_rows}</table>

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
<table>
<tr><th>Priority</th><th>Severity</th><th>Finding</th><th>Status</th><th>Confidence</th><th>Component</th><th>CVE</th><th>Exploit</th><th>Evidence</th><th>CVSS</th></tr>
{findings_rows}
</table>

<h2>Confirmed Vulnerabilities ({len(report['confirmed'])})</h2>
<ul>{''.join(f"<li>{esc(f['severity'].upper())} - {esc(f['title'])}</li>" for f in report['confirmed']) or '<li>None</li>'}</ul>

<h2>Potential (suspected) Vulnerabilities ({len(report['suspected'])})</h2>
<ul>{''.join(f"<li>{esc(f['severity'].upper())} - {esc(f['title'])}</li>" for f in report['suspected']) or '<li>None</li>'}</ul>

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
