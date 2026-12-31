"""Evidencia legible de la regla única de prioridad de hallazgos."""

import html as html_lib
import json
import sqlite3
from pathlib import Path

from wpsentinel.core.priority import PRIORITY_RULE_DESCRIPTION, compute_priority
from wpsentinel.reporting.osv import render_osv
from wpsentinel.reporting.report import build_report, render_html, render_json, render_markdown
from wpsentinel.reporting.sarif import render_sarif
from wpsentinel.storage.database import Database, SCHEMA


def _finding(title, *, severity="info", cve=None, cvss=None, epss=None, kev=False):
    extra = {}
    if epss is not None:
        extra["epss_score"] = epss
    if kev:
        extra["kev"] = {"known_exploited": True}
    return {
        "id": title,
        "title": title,
        "severity": severity,
        "confidence": "medium",
        "status": "detected",
        "cve": cve or [],
        "cvss": cvss,
        "extra": extra,
    }


def test_kev_supera_cvss_alto():
    # Un KEV con CVSS 6.5 siempre queda arriba de un CVE sin KEV con CVSS 9.8.
    kev_score, kev_band = compute_priority(_finding(
        "KEV activo", severity="low", cve=["CVE-2024-0001"],
        cvss=6.5, epss=0.01, kev=True))
    non_kev_score, _ = compute_priority(_finding(
        "CVE grave", severity="critical", cve=["CVE-2024-0002"],
        cvss=9.8, epss=0.999))

    assert kev_band == "CRITICAL"
    assert 900 <= kev_score <= 1000
    assert non_kev_score < 900
    assert kev_score > non_kev_score


def test_epss_mayor_gana_con_cvss_un_poco_menor():
    # La mayor explotabilidad EPSS gana aunque su CVSS sea ligeramente menor.
    epss_gana = compute_priority(_finding(
        "Mayor EPSS", cve=["CVE-2024-0001"], cvss=7.5, epss=0.95))
    cvss_menor_epss = compute_priority(_finding(
        "Menor EPSS", cve=["CVE-2024-0002"], cvss=8.0, epss=0.80))

    assert epss_gana[0] > cvss_menor_epss[0]


def test_cvss_gana_si_la_diferencia_epss_es_pequena():
    # El trade-off inverso: CVSS gana cuando la diferencia EPSS es pequeña.
    epss_algo_mayor = compute_priority(_finding(
        "EPSS algo mayor", cve=["CVE-2024-0001"], cvss=7.0, epss=0.70))
    cvss_mayor = compute_priority(_finding(
        "CVSS mayor", cve=["CVE-2024-0002"], cvss=8.0, epss=0.68))

    assert cvss_mayor[0] > epss_algo_mayor[0]


def test_hardening_critico_supera_cve_con_epss_minimo():
    # Un hallazgo crítico de hardening supera un CVE poco explotable aunque tenga CVSS 9.8.
    hardening = compute_priority(_finding("wp-config expuesto", severity="critical"))
    cve_poco_explotable = compute_priority(_finding(
        "CVE casi nunca explotado", severity="critical",
        cve=["CVE-2024-0001"], cvss=9.8, epss=0.001))

    assert hardening[1] == "CRITICAL"
    assert hardening[0] > cve_poco_explotable[0]


def test_info_no_supera_una_banda_superior():
    # INFO queda en su banda baja y nunca supera un hallazgo de banda LOW.
    info = compute_priority(_finding("Dato informativo", severity="info"))
    low = compute_priority(_finding("Hallazgo bajo", severity="low"))

    assert info[1] == "INFO"
    assert low[1] == "LOW"
    assert info[0] < low[0]


def test_cve_sin_intel_usa_fallback_de_severidad():
    # Un CVE antiguo sin EPSS/CVSS usa severidad propia y nunca queda sin score.
    score, band = compute_priority(_finding(
        "CVE sin inteligencia", severity="high", cve=["CVE-2020-0001"]))

    assert (score, band) == (700, "HIGH")


def test_partial_intel_uses_native_priority_rationale_in_reports():
    db = Database(":memory:")
    db.create_scan("s1", "https://example.test", "example.test", "https", "normal")
    db.add_finding("s1", _finding(
        "CVSS without EPSS", severity="critical", cve=["CVE-2024-0001"], cvss=10.0))

    finding = db.get_finding("s1", "CVSS without EPSS")
    assert (finding["priority_score"], finding["priority_band"]) == (850, "CRITICAL")
    report = build_report("s1", db)
    markdown = render_markdown(report)
    report_html = render_html(report)

    assert "EPSS or CVSS missing; native severity fallback (CRITICAL)" in markdown
    assert "CVE-2024-0001 · CVSS 10,0" in report_html
    assert "Severity fallback" not in report_html


def test_cvss_sin_epss_usa_severidad_nativa():
    # CVSS alto aislado no debe convertirse en una prioridad LOW por EPSS=0 implícito.
    score, band = compute_priority(_finding(
        "CVE con CVSS solamente", severity="critical",
        cve=["CVE-2024-0001"], cvss=10.0))

    assert (score, band) == (850, "CRITICAL")


def test_epss_sin_cvss_usa_severidad_nativa():
    # EPSS aislado no desplaza el hallazgo de su severidad nativa.
    score, band = compute_priority(_finding(
        "CVE con EPSS solamente", severity="high",
        cve=["CVE-2024-0001"], epss=0.9))

    assert (score, band) == (700, "HIGH")


def test_epss_y_cvss_presentes_conservan_formula_ponderada():
    score, band = compute_priority(_finding(
        "CVE con ambos signals", severity="low", cve=["CVE-2024-0001"],
        cvss=10.0, epss=0.9))

    # round((0.60 * 0.9 + 0.40 * 1.0) * 899) == 845.
    assert (score, band) == (845, "CRITICAL")


def test_kev_sigue_siendo_override_1000_con_un_signal_ausente():
    score, band = compute_priority(_finding(
        "KEV con CVSS solamente", severity="low", cve=["CVE-2024-0001"],
        cvss=10.0, kev=True))

    assert (score, band) == (1000, "CRITICAL")


def test_actualizar_epss_y_kev_repersist_prioridad():
    # EPSS solo no eleva prioridad por diseño; CVSS permite probar que al llegar
    # el segundo signal se aplica la fórmula. KEV sigue sobrescribiendo ambos.
    db = Database(":memory:")
    db.create_scan("s1", "https://example.test", "example.test", "https", "normal")
    db.add_finding("s1", _finding(
        "Intel evolutiva", severity="low", cve=["CVE-2024-0001"], cvss=8.0))

    initial = db.get_finding("s1", "Intel evolutiva")
    db.update_finding_extra("s1", "Intel evolutiva", epss_score=0.90)
    with_epss = db.get_finding("s1", "Intel evolutiva")
    db.update_finding_extra(
        "s1", "Intel evolutiva", kev={"known_exploited": True})
    with_kev = db.get_finding("s1", "Intel evolutiva")

    assert initial["priority_score"] == 300
    assert with_epss["priority_score"] > initial["priority_score"]
    assert with_kev["priority_score"] == 1000
    assert with_kev["priority_band"] == "CRITICAL"


def test_evento_sse_incluye_priority_score_persistido(monkeypatch):
    # El evento SSE recibe el score que escribió SQLite, para ordenar al insertarlo.
    from types import SimpleNamespace

    from wpsentinel.engines import base as base_module
    from wpsentinel.engines.base import BaseEngine
    from wpsentinel.models import Finding

    db = Database(":memory:")
    db.create_scan("s1", "https://example.test", "example.test", "https", "normal")
    events = []
    monkeypatch.setattr(base_module, "emit",
                        lambda event_type, **payload: events.append((event_type, payload)))
    finding = Finding(id="sse-finding", title="Hallazgo SSE", severity="high",
                      cve=["CVE-2024-0001"], cvss=8.0)
    BaseEngine()._persist(SimpleNamespace(scan_id="s1", db=db), [finding], [], [])

    created = next(payload["finding"] for event, payload in events
                   if event == "finding.created")
    persisted = db.get_finding("s1", "sse-finding")
    assert created["priority_score"] == persisted["priority_score"]
    assert created["priority_band"] == persisted["priority_band"]


def test_evento_sse_refleja_prioridad_despues_de_enriquecer(monkeypatch):
    # Con CVSS ya presente, EPSS completa el par y el evento publica el nuevo score.
    # EPSS aislado no elevaría prioridad: por diseño usaría severidad nativa.
    from wpsentinel.core.intelligence import exploit

    db = Database(":memory:")
    db.create_scan("s1", "https://example.test", "example.test", "https", "normal")
    db.add_finding("s1", _finding(
        "CVE enriquecido", severity="low", cve=["CVE-2024-0001"], cvss=8.0))
    before = db.get_finding("s1", "CVE enriquecido")["priority_score"]
    events = []
    monkeypatch.setattr(exploit, "emit",
                        lambda event_type, **payload: events.append((event_type, payload)))

    # No se consulta red: las dos fuentes se sustituyen por respuestas de prueba.
    monkeypatch.setattr(exploit, "fetch_epss",
                        lambda cve: {"score": 0.9, "percentile": 0.99})
    monkeypatch.setattr(exploit, "kev_lookup", lambda cve: None)
    exploit.enrich_scan("s1", db)

    updated = next(payload["finding"] for event, payload in events
                   if event == "finding.updated")
    after = db.get_finding("s1", "CVE enriquecido")
    assert after["priority_score"] > before
    assert updated["priority_score"] == after["priority_score"]


def test_migracion_recalcula_prioridad_de_hallazgo_antiguo(tmp_path):
    # La migración agrega las columnas y recalcula filas viejas sin dejar scores nulos.
    old_schema = SCHEMA.replace(
        "    created_at REAL,\n    priority_score INTEGER NOT NULL DEFAULT 0,\n"
        "    priority_band TEXT NOT NULL DEFAULT 'INFO'\n",
        "    created_at REAL\n",
    )
    path = str(tmp_path / "legacy.db")
    raw = sqlite3.connect(path)
    raw.executescript(old_schema)
    raw.execute(
        "INSERT INTO findings (id,scan_id,title,severity,confidence,status,cve,cvss,extra,created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        ("old-1", "old-scan", "Hallazgo viejo", "high", "medium", "detected",
         json.dumps(["CVE-2020-0001"]), None, "{}", 1.0),
    )
    raw.commit()
    raw.close()

    db = Database(path)
    old = db.get_finding("old-scan", "old-1")

    assert old["priority_score"] == 700
    assert old["priority_band"] == "HIGH"
    assert old["priority_score"] is not None


def test_panel_y_cinco_exporters_respetan_orden_persistido():
    # El panel/API y HTML, JSON, Markdown, SARIF y OSV leen score persistido en orden descendente.
    db = Database(":memory:")
    db.create_scan("s1", "https://example.test", "example.test", "https", "normal")
    db.add_finding("s1", _finding(
        "01 KEV primero", severity="low", cve=["CVE-2024-0001"],
        cvss=6.5, epss=0.01, kev=True))
    db.add_finding("s1", _finding(
        "02 Hardening crítico", severity="critical"))
    db.add_finding("s1", _finding(
        "03 CVE de EPSS bajo", severity="high", cve=["CVE-2024-0002"],
        cvss=9.8, epss=0.001))

    expected = ["01 KEV primero", "02 Hardening crítico", "03 CVE de EPSS bajo"]
    assert [f["title"] for f in db.list_findings("s1")] == expected

    report = build_report("s1", db)
    assert [f["title"] for f in report["findings"]] == expected
    json_report = json.loads(render_json(report))
    assert [f["title"] for f in json_report["findings"]] == expected
    assert json_report["findings"][0]["priority_score"] == 1000
    assert json_report["findings"][0]["priority_band"] == "CRITICAL"
    assert json_report["priority_rule"] == PRIORITY_RULE_DESCRIPTION
    ui_html = (Path(__file__).parents[1] / "wpsentinel" / "web" / "static" /
               "index.html").read_text(encoding="utf-8")
    assert PRIORITY_RULE_DESCRIPTION in html_lib.unescape(ui_html)
    assert "if(epss===null||cvss===null)" in ui_html
    markdown = render_markdown(report)
    assert markdown.index("01 KEV primero") < markdown.index("02 Hardening crítico")
    assert markdown.index("02 Hardening crítico") < markdown.index("03 CVE de EPSS bajo")
    assert "1.00% exploitation probability" in markdown
    assert "**CVSS**: 6.5" in markdown
    html = render_html(report)
    assert html.index("01 KEV primero") < html.index("02 Hardening crítico")
    assert html.index("02 Hardening crítico") < html.index("03 CVE de EPSS bajo")
    assert "En CISA KEV" in html
    assert "6,5" in html and "EPSS 0,01" in html

    sarif_doc = json.loads(render_sarif("s1", db))
    assert sarif_doc["runs"][0]["properties"]["priority_rule"] \
        == PRIORITY_RULE_DESCRIPTION
    sarif = sarif_doc["runs"][0]["results"]
    assert [item["message"]["text"] for item in sarif] == expected
    assert sarif[0]["properties"]["priority_score"] == 1000
    assert sarif[0]["properties"]["cvss"] == 6.5
    assert sarif[0]["properties"]["epss_score"] == 0.01
    assert sarif[0]["properties"]["cisa_kev"] is True
    osv = json.loads(render_osv("s1", db))
    assert [item["summary"] for item in osv] == expected
    assert osv[0]["database_specific"]["priority_rule"] == PRIORITY_RULE_DESCRIPTION
    assert osv[0]["database_specific"]["priority_score"] == 1000
    assert osv[0]["severity"][0]["score"] == 6.5
    assert osv[0]["database_specific"]["epss_score"] == 0.01
    assert osv[0]["database_specific"]["cisa_kev"] is True


def test_cvss_cero_sin_vector_o_ausente_usa_severidad_nativa():
    from wpsentinel.core.priority import effective_cvss
    score, band = compute_priority(_finding(
        "CVSS cero sin vector", severity="medium", cve=["CVE-2026-0001"],
        cvss=0.0, epss=0.05))
    assert (score, band) == (500, "MEDIUM")
    assert effective_cvss({"cvss": 0.0, "extra": {}}) is None
    assert effective_cvss({"cvss": None, "extra": {"epss_score": 0.05}}) is None
    # EPSS alone does not activate the weighted formula either.
    score2, band2 = compute_priority(_finding(
        "CVSS ausente", severity="low", cve=["CVE-2026-0002"],
        cvss=None, epss=0.90))
    assert (score2, band2) == (300, "LOW")


def test_cvss_real_con_epss_usa_formula_y_kev_sigue_en_1000():
    score, band = compute_priority(_finding(
        "CVSS real y EPSS", severity="info", cve=["CVE-2026-0003"],
        cvss=9.8, epss=0.05))
    assert score == 379
    assert band == "LOW"
    kev_score, kev_band = compute_priority(_finding(
        "KEV con CVSS ausente", severity="info", cve=["CVE-2026-0004"],
        cvss=0.0, epss=0.05, kev=True))
    assert (kev_score, kev_band) == (1000, "CRITICAL")


def test_cvss_ausente_no_se_muestra_como_cero_en_reportes_ni_sarif():
    db = Database(":memory:")
    db.create_scan("s1", "https://example.test", "example.test", "https", "normal")
    db.add_finding("s1", _finding(
        "CVE sin CVSS", severity="medium", cve=["CVE-2026-0005"],
        cvss=0.0, epss=0.05))
    finding = db.get_finding("s1", "CVE sin CVSS")
    assert finding["cvss"] is None
    assert (finding["priority_score"], finding["priority_band"]) == (500, "MEDIUM")
    report = build_report("s1", db)
    markdown = render_markdown(report)
    html_doc = render_html(report)
    json_doc = json.loads(render_json(report))
    sarif_doc = json.loads(render_sarif("s1", db))
    assert "CVSS 0,0" not in html_doc
    assert "CVE-2026-0005 · CVSS —" in html_doc
    assert "**CVSS**: —" in markdown
    assert "CVSS 0" not in markdown
    assert json_doc["findings"][0]["cvss"] is None
    assert "cvss" not in sarif_doc["runs"][0]["results"][0]["properties"]
