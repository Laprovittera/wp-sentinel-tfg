"""HTML report regressions: presentation, counts, architecture and panel criteria."""

import json
import re
from pathlib import Path

from wpsentinel.models import EngineResult, EngineState, Evidence, Finding, Technology
from wpsentinel.reporting.report import build_report, render_html, render_json
from wpsentinel.storage.database import Database


def _mk_scan(tmp_path):
    db = Database(str(tmp_path / "report.db"))
    db.create_scan(
        "scan-1", "https://example.test", "example.test", "https", "normal",
        config={"authorized": True, "fleet": True, "selected": ["nuclei"],
                "excluded": ["sqlmap"]},
    )
    db.save_target({
        "scan_id": "scan-1", "raw": "https://example.test", "host": "example.test",
        "ip": "203.0.113.10", "base_url": "https://example.test",
        "authorized": False, "is_wordpress": True, "fingerprint": {},
    })
    db.add_technology("scan-1", Technology("WordPress", version="7.1.5", category="cms",
                                           confidence="high", source="custom_wp").to_dict())
    db.add_technology("scan-1", Technology("akismet", version="5.3", category="plugin",
                                           confidence="confirmed", source="custom_wp").to_dict())
    db.add_technology("scan-1", Technology("astra", version="4.14.3", category="theme",
                                           confidence="confirmed", source="custom_wp").to_dict())
    db.add_finding("scan-1", Finding(
        id="f-crit", scan_id="scan-1", title="Critical native",
        description="Critical finding with long description " + "x" * 300,
        severity="critical", confidence="confirmed", status="detected",
        category="exposure", url="https://example.test/critical",
        evidence=[Evidence(type="http", description="proof",
                           body_snippet="A" * 350 + "TAIL-MARKER")],
    ).to_dict())
    db.add_finding("scan-1", Finding(
        id="f-intel", scan_id="scan-1", title="CVE finding",
        description="CVE with intel", severity="high", confidence="confirmed",
        status="detected", category="known-vulnerabilities",
        url="https://example.test/cve", cve=["CVE-2024-1234"], cvss=9.8,
        extra={"epss_score": 0.42, "epss_percentile": 0.97,
               "kev": {"known_exploited": True}, "exploit_public": True},
    ).to_dict())
    db.add_finding("scan-1", Finding(
        id="f-wapiti", scan_id="scan-1", title="Wapiti fingerprint",
        description=json.dumps({"name": "elementor", "versions": ["4.4.2"],
                                "categories": ["WordPress plugins"]}),
        severity="info", confidence="medium", status="detected",
        category="fingerprint-web-technology", source_engines=["wapiti"],
    ).to_dict())
    db.upsert_engine_result("scan-1", EngineResult(
        engine="wapiti", scan_id="scan-1", state=EngineState.PARTIAL, duration=12.345,
        summary="partial engine", stats={},
    ))
    db.upsert_engine_result("scan-1", EngineResult(
        engine="wappalyzer", scan_id="scan-1", state=EngineState.SKIPPED, duration=1.0,
        summary="not installed", stats={},
    ))
    return db


def _card_counts(html):
    return {
        k: int(re.search(rf'id="count-{k}">(\d+)<', html).group(1))
        for k in ("critical", "high", "medium", "low", "info")
    }


def test_html_report_has_valid_markup_findings_and_counts(tmp_path):
    db = _mk_scan(tmp_path)
    report = build_report("scan-1", db)
    html = render_html(report)

    # A1/A2: no Python list rendering and no broken quote classes.
    assert "class=\"'badge" not in html
    assert "class=\"'fdesc" not in html
    assert "\\'" not in html
    assert '=""' not in html
    assert "class=\"badge badge-critical\"" in html
    assert 'class="fdesc"' in html

    # A3: exact columns; old columns removed; no priority fallback line.
    assert "PRIORIDAD" in html and "HALLAZGO" in html and "EVIDENCIA" in html
    assert "<th>Severity</th>" not in html
    assert "<th>CVE</th>" not in html
    assert "<th>CVSS</th>" not in html
    assert "<th>Exploit</th>" not in html
    assert "Severity fallback" not in html
    assert "CVE-2024-1234 · CVSS 9,8 · EPSS 0,42 (percentil 97) · En CISA KEV · Exploit público" in html
    assert "<summary>ver evidencia</summary>" in html
    assert "TAIL-MARKER" in html
    assert "word-break:break-word" in html
    assert "word-break:break-all" not in html

    # A4: readable configuration table, no raw JSON block.
    assert "<h2>Scan Configuration</h2>" in html
    assert "<pre><code>" not in html
    assert "Autorización confirmada" in html and "Sí" in html
    assert "Modo Fleet" in html and "Todos los del perfil" not in html
    assert "Seleccionados: nuclei" in html and "Excluidos: sqlmap" in html

    # A5: counts equal priority_counts / JSON and risk isn't Low with a critical.
    assert _card_counts(html) == report["priority_counts"]
    json_doc = json.loads(render_json(report))
    assert json_doc["priority_counts"] == _card_counts(html)
    assert report["priority_counts"]["critical"] >= 1
    assert report["risk"]["label"] != "Low"
    # Executive summary states the risk label without the numeric score.
    assert not re.search(r'Overall risk:\s*<b>[^<]+</b> \(score', html)

    # A6/A7: detected WP version and plugin/theme names.
    assert "WordPress: <b>7.1.5</b>" in html
    assert "akismet" in html and "5.3" in html
    assert "astra" in html and "4.14.3" in html
    assert "elementor" in html and "4.4.2" in html

    # A8: duration one decimal, real findings count by engine, partial/skipped styles.
    assert "12.3s" in html
    assert '<span class="st-partial">partial</span>' in html
    assert '<span class="st-skipped">skipped</span>' in html
    assert re.search(r'<tr><td>wapiti</td>.*?<td>12.3s</td><td>1</td>', html)
    assert re.search(r'<tr><td>wappalyzer</td>.*?<td>1.0s</td><td>0</td>', html)


def test_html_report_architecture_svg_without_overlap(tmp_path):
    db = _mk_scan(tmp_path)
    report = build_report("scan-1", db)
    report["architecture"] = {
        "host": "example.test",
        "hosts": [
            {"host": "example.test", "ip": "203.0.113.10", "asn": "AS64500",
             "asn_name": "Example Hosting", "country": "CL", "asn_country": "LT"},
            {"host": "example.test", "ip": "203.0.113.11", "asn": "AS64500",
             "asn_name": "Example Hosting", "country": "CL", "asn_country": "LT"},
            {"host": "example.test", "ip": "203.0.113.12", "asn": "AS64500",
             "asn_name": "Example Hosting", "country": "CL", "asn_country": "LT"},
            {"host": "mail.example.test", "ip": "198.51.100.20", "asn": "AS64501",
             "asn_name": "Other Hosting", "country": "US", "asn_country": "US"},
        ],
        "rollup": {
            "countries": {"CL": 3, "US": 1},
            "networks": {
                "AS64500": {"asn": "AS64500", "name": "Example Hosting",
                            "country": "LT", "count": 3},
                "AS64501": {"asn": "AS64501", "name": "Other Hosting",
                            "country": "US", "count": 1},
            },
            "total_hosts": 4,
        },
    }
    html = render_html(report)
    assert "<h2>Arquitectura</h2>" in html
    assert "Países / ubicaciones" in html and "Hosting / ASN" in html
    assert "AS64500" in html and "Example Hosting" in html
    assert "203.0.113.10" in html and "203.0.113.12" in html
    assert "Países / ubicaciones usa la geolocalización de cada IP" in html
    assert "Total de hosts: <b>4</b>" in html
    assert 'fill="none" stroke="#3b4a52" stroke-width="1.2"' in html
    assert 'class="arch-detail" fill="#8BA8AA"' in html
    assert 'class="arch-caption" fill="#8BA8AA"' in html
    assert "DNS → IP → ASN</text>" in html
    assert "Example Hosting · LT" in html
    assert "Example Hosting · CL" not in html
    ip_ys = sorted(float(y) for y in re.findall(
        r'class="arch-node arch-ip"[^>]*data-kind="ip" data-y="([0-9.]+)"', html))
    net_ys = sorted(float(y) for y in re.findall(
        r'class="arch-node arch-network"[^>]*data-kind="network" data-y="([0-9.]+)"', html))
    assert len(ip_ys) == 4
    assert all(b - a >= 30 for a, b in zip(ip_ys, ip_ys[1:]))
    assert len(net_ys) == 2
    assert net_ys[1] - net_ys[0] >= 50


def test_panel_uses_same_findings_columns_and_priority_counts():
    root = Path(__file__).parents[1]
    html = (root / "wpsentinel" / "web" / "static" / "index.html").read_text(encoding="utf-8")
    assert "<th>PRIORIDAD</th>" in html and "<th>HALLAZGO</th>" in html
    assert "<th>EVIDENCIA</th>" in html
    assert "<th>CVE</th>" not in html and "<th>Exploit</th>" not in html
    assert "<th>Severity</th>" not in html
    assert "function findingIntelLine" in html
    assert "const band=String(f.priority_band||'INFO').trim().toLowerCase()" in html
    assert "function validCvss(value)" in html
    assert "parts.push('CVSS —')" in html
    assert "IP_SLOT=34" in html and "networkY(index)" in html
    assert "raw.size" in html and "requestAnimationFrame(()=>renderDnsArchitectureGraph" in html
    assert "Hosting / Networks: país de registro del ASN" in html
    assert "Sin geolocalización" in html
    assert "word-break:break-word" in html
