"""Pruebas offline de fuentes pasivas y compatibilidad con hallazgos legacy."""

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from wpsentinel.core.pipeline import build_plan
from wpsentinel.core.surface import build_architecture, build_dnsdumpster
from wpsentinel.engines import passive_sources
from wpsentinel.engines.base import BaseEngine, ScanContext
from wpsentinel.engines.passive_sources import PassiveSourcesEngine
from wpsentinel.engines.subfinder import SubfinderEngine
from wpsentinel.engines.sources import available_sources
from wpsentinel.engines.sources import base as source_base
from wpsentinel.engines.sources.anubisdb import AnubisDBSource
from wpsentinel.engines.sources.censys import CensysSource
from wpsentinel.engines.sources.certspotter import CertSpotterSource
from wpsentinel.engines.sources.crtsh import CrtShSource
from wpsentinel.engines.sources.hackertarget import __doc__ as hackertarget_note
from wpsentinel.engines.sources.liveness import resolve_and_probe
from wpsentinel.engines.sources.meta_ct import MetaCTSource
from wpsentinel.engines.sources.rapiddns import RapidDNSSource
from wpsentinel.engines.sources.schema import SourceRecord
from wpsentinel.engines.sources.sitedossier import SiteDossierSource
from wpsentinel.engines.sources.subdomain_center import SubdomainCenterSource
from wpsentinel.engines.sources.subfinder import SubfinderSource
from wpsentinel.engines.sources.wayback_cdx import WaybackCDXSource
from wpsentinel.models import EngineResult, EngineState, Evidence, Finding
from wpsentinel.net import HttpResult
from wpsentinel.storage.database import Database
from wpsentinel.target import Target


@pytest.fixture(autouse=True)
def _cache_temporal(monkeypatch, tmp_path):
    monkeypatch.setenv("WPS_SOURCES_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("WPS_SOURCES_CACHE_TTL_SECONDS", "3600")
    monkeypatch.setattr(source_base, "_wait_source_rate", lambda *args: None)
    for name in (
        "WPS_SOURCE_CERTSPOTTER_API_KEY", "WPS_SOURCE_CENSYS_API_ID",
        "WPS_SOURCE_CENSYS_API_SECRET", "WPS_SOURCE_META_CT_TOKEN",
        "WPS_SOURCE_META_CT_URL", "WPS_SOURCE_META_CT_ENABLED",
        "WPS_SOURCE_SITEDOSSIER_ENABLED", "WPS_SOURCE_RAPIDDNS_ENABLED",
        "WPS_SOURCE_WEBPAGETEST_API_KEY", "WPS_SOURCE_HARDENIZE_USERNAME",
        "WPS_SOURCE_HARDENIZE_PASSWORD", "WPS_SOURCE_HARDENIZE_ORG",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize(
    ("source_type", "body", "expected_host", "env"),
    [
        (CrtShSource, '[{"id":1,"name_value":"*.API.example.com\\nexample.com",'
         '"not_before":"2026-01-01","not_after":"2027-01-01"}]',
         "api.example.com", {}),
        (SubdomainCenterSource, '["api.example.com", "outside.invalid"]',
         "api.example.com", {}),
        (AnubisDBSource, '["api.example.com", "example.com"]',
         "api.example.com", {}),
        (WaybackCDXSource, '[ ["original","timestamp","statuscode"],'
         '["https://api.example.com/path","20260102030405","200"] ]',
         "api.example.com", {}),
        (CertSpotterSource, '[{"id":"cert-1","dns_names":["api.example.com"],'
         '"not_before":"2026-01-01","not_after":"2027-01-01"}]',
         "api.example.com", {"WPS_SOURCE_CERTSPOTTER_API_KEY": "test-token"}),
        (CensysSource, '{"result":{"hits":[{"names":["api.example.com"],'
         '"fingerprint_sha256":"abc","parsed":{"validity":{"start":"2026-01-01",'
         '"end":"2027-01-01"}}}]}}', "api.example.com", {
             "WPS_SOURCE_CENSYS_API_ID": "test-id",
             "WPS_SOURCE_CENSYS_API_SECRET": "test-secret",
         }),
        (MetaCTSource, '{"certificates":[{"dns_names":["api.example.com"]}]}',
         "api.example.com", {"WPS_SOURCE_META_CT_TOKEN": "test-token",
                              "WPS_SOURCE_META_CT_URL": "https://ct.example.test/api",
                              "WPS_SOURCE_META_CT_ENABLED": "1"}),
        (SiteDossierSource, '<a href="https://api.example.com/">API</a>',
         "api.example.com", {"WPS_SOURCE_SITEDOSSIER_ENABLED": "1"}),
        (RapidDNSSource, '<a href="https://api.example.com/">API</a>',
         "api.example.com", {"WPS_SOURCE_RAPIDDNS_ENABLED": "1"}),
    ],
)
def test_cada_adaptador_parsea_fixture_y_filtra_fuera_de_scope(
    source_type, body, expected_host, env, monkeypatch
):
    # Fixtures locales prueban el contrato de cada adaptador sin consultar APIs.
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    source = source_type()
    source._get_text = lambda url, **kwargs: (body, url)

    outcome = source.collect("EXAMPLE.com.")

    assert outcome.error is None
    assert expected_host in {record["value"] for record in outcome.records}
    assert all(record["domain"] == "example.com" for record in outcome.records)
    assert all(record["source"] == source.name for record in outcome.records)
    assert all(record["license"] for record in outcome.records)
    assert "outside.invalid" not in {record["value"] for record in outcome.records}


def test_fuentes_amarillas_quedan_deshabilitadas_sin_key_o_opt_in():
    # Los módulos amarillos no hacen solicitudes si falta su configuración explícita.
    for source in (CertSpotterSource(), CensysSource(), MetaCTSource(),
                   SiteDossierSource(), RapidDNSSource()):
        source._get_text = lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("no debe consultar sin configuración")
        )
        outcome = source.collect("example.com")
        assert outcome.skipped is True
        assert outcome.records == []


def test_hackertarget_sigue_como_stub_y_no_se_registra():
    # La fuente roja permanece documentada, pero no llega al registro ejecutable.
    assert "red-license stub" in hackertarget_note.lower()
    assert "hackertarget" not in {source.name for source in available_sources()}


def test_cache_ttl_reusa_resultados_y_coalesce_llamadas_concurrentes(monkeypatch):
    # Dos scans simultáneos del mismo dominio comparten una sola consulta/cache.
    class FixtureSource(source_base.SourceBase):
        name = "fixture-cache-concurrent"
        calls = 0

        def fetch_raw(self, domain, keys, deadline):
            self.calls += 1
            time.sleep(0.03)
            return "fixture", [{"host": "api." + domain}]

    source = FixtureSource()
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: source.collect("example.com"), range(2)))

    assert source.calls == 1
    assert sorted(outcome.cache_hit for outcome in outcomes) == [False, True]
    cached_records = [record for outcome in outcomes for record in outcome.records]
    assert len(cached_records) == 2
    assert {record["cache_hit"] for record in cached_records} == {False, True}


def test_falla_de_un_proveedor_se_convierte_en_outcome_y_no_se_propaga():
    # Una excepción del proveedor queda aislada para permitir continuar el scan.
    class BrokenSource(source_base.SourceBase):
        name = "fixture-broken"

        def fetch_raw(self, domain, keys, deadline):
            raise TimeoutError("fixture timeout")

    outcome = BrokenSource().collect("example.com")

    assert outcome.records == []
    assert outcome.error.startswith("TimeoutError:")


def test_transporte_compartido_limita_timeout_a_diez_segundos(monkeypatch):
    # El cliente común nunca entrega a una fuente un timeout superior al SPEC.
    seen = {}

    def fake_request(url, **kwargs):
        seen.update(kwargs)
        return SimpleNamespace(error=None, status_code=200, body="ok", final_url=url)

    monkeypatch.setattr(source_base, "request", fake_request)
    source = CrtShSource()
    body, _ = source._get_text(
        "https://source.example.test", deadline=time.monotonic() + 30
    )

    assert body == "ok"
    assert 0 < seen["timeout"] <= 10


def test_dedup_normaliza_cross_source_sin_perder_evidencia():
    # Hostnames equivalentes forman un solo grupo con todos sus proveedores.
    record_a = _record("crt.sh", "API.Example.com.", "/tmp/a.raw")
    record_b = _record("subfinder", "api.example.com", "/tmp/subfinder.jsonl")
    groups = PassiveSourcesEngine._group_records("example.com", [record_a, record_b])

    assert list(groups) == ["api.example.com"]
    assert groups["api.example.com"]["sources"] == {"crt.sh", "subfinder"}
    assert len(groups["api.example.com"]["records"]) == 2


def test_liveness_solo_consulta_dns_y_http_para_nombre_recibido(monkeypatch):
    # La prueba usa DNS simulado: solo se hace HEAD tras resolver el host exacto.
    requests = []

    def fake_request(url, method="GET", params=None, **kwargs):
        requests.append((url, method, params))
        if "dns-query" in url:
            answer = ([{"name": "api.example.com", "type": 1, "data": "203.0.113.10"}]
                      if params["type"] == "A" else [])
            return HttpResult(True, 200, {}, json.dumps({"Status": 0, "Answer": answer}), url)
        return HttpResult(True, 405, {}, "", url)

    monkeypatch.setattr("wpsentinel.engines.sources.liveness.request", fake_request)
    result = resolve_and_probe("api.example.com")

    assert result["resolved_ips"] == ["203.0.113.10"]
    assert result["alive"] is True
    assert result["http_reachable"] is True
    assert result["http_status"] == 405
    assert all("api.example.com" in str(params) for url, _, params in requests if params)


def test_dns_nxdomain_marca_no_vivo_y_no_conecta_http(monkeypatch):
    # NXDOMAIN de ambos tipos informa no vivo; no se intenta una conexión HTTP.
    calls = []

    def fake_request(url, method="GET", params=None, **kwargs):
        calls.append(method)
        return HttpResult(True, 200, {}, '{"Status":3}', url)

    monkeypatch.setattr("wpsentinel.engines.sources.liveness.request", fake_request)
    result = resolve_and_probe("missing.example.com")

    assert result["alive"] is False
    assert result["resolved_ips"] == []
    assert calls == ["GET", "GET"]


def test_agregador_invoca_subfinder_una_vez_deduplica_y_reusa_legacy_finding(
    tmp_path, monkeypatch
):
    # El objeto exacto de parse se enriquece in-place y mantiene el contrato legacy.
    db = Database(str(tmp_path / "sources.db"))
    db.create_scan("scan-sources", "https://example.com", "example.com", "https", "normal")
    db.save_target({"scan_id": "scan-sources", "host": "example.com",
                    "authorized": False, "ip": ""})
    ctx = ScanContext(
        "scan-sources", Target(raw="https://example.com").normalize(), "normal", {},
        threading.Event(), db, {},
    )
    monkeypatch.setattr("wpsentinel.engines.subfinder.get_config", lambda: SimpleNamespace(
        work_dir=tmp_path / "work"
    ))
    parser = SubfinderEngine()
    parsed = parser.parse(
        '{"host":"api.example.com","input":"example.com","source":"crtsh"}\n',
        "", ctx,
    )
    original, = parsed.findings
    original_evidence = original.evidence[0]
    assert parser.parsed_findings[0] is original
    calls = {"subfinder": 0}

    def fake_subfinder_run(self, ctx):
        calls["subfinder"] += 1
        self.parsed_findings = parser.parsed_findings
        self._persist(ctx, self.parsed_findings, [], [])
        result = EngineResult(
            engine="subfinder", scan_id=ctx.scan_id, version="2.12.0",
            state=EngineState.COMPLETED, findings=1,
        )
        ctx.db.upsert_engine_result(ctx.scan_id, result)
        return result

    monkeypatch.setattr(SubfinderEngine, "run", fake_subfinder_run)

    class FixtureSource:
        name = "crt.sh"

        def collect(self, domain):
            return source_base.SourceOutcome(records=[_record("crt.sh", "api.example.com",
                                                              "/tmp/crt.raw")])

    monkeypatch.setattr(passive_sources, "available_sources", lambda: [FixtureSource()])
    monkeypatch.setattr(passive_sources, "resolve_and_probe", lambda host: {
        "resolved_ips": ["203.0.113.10"], "alive": True,
        "http_reachable": True, "http_status": 200,
        "liveness_checked_at": "2026-10-03T00:00:00+00:00", "liveness_errors": [],
    })
    monkeypatch.setattr(passive_sources, "get_config", lambda: SimpleNamespace(
        work_dir=tmp_path / "work"
    ))
    monkeypatch.setattr("wpsentinel.core.surface._resolve_a", lambda *args, **kwargs: (
        (_ for _ in ()).throw(AssertionError("no re-resolution of stored source IPs"))
    ))
    persisted = []
    persist = BaseEngine._persist

    def capture_passive_findings(engine, context, findings, techs, endpoints):
        if engine.name == "passive_sources":
            persisted.extend(findings)
        return persist(engine, context, findings, techs, endpoints)

    monkeypatch.setattr(BaseEngine, "_persist", capture_passive_findings)

    result = PassiveSourcesEngine().run(ctx)
    rows = db.list_findings("scan-sources")
    subdomain = next(row for row in rows if row["title"].startswith("subfinder: subdomain "))

    assert result.state.value == "completed"
    assert calls["subfinder"] == 1
    assert persisted[0] is original
    assert len([row for row in rows if row["title"].startswith("subfinder: subdomain ")]) == 1
    assert subdomain["id"] == original.id
    assert subdomain["category"] == "recon"
    assert subdomain["title"] == "subfinder: subdomain api.example.com"
    assert subdomain["extra"]["alive"] is True
    assert subdomain["extra"]["resolved_ips"] == ["203.0.113.10"]
    assert {r["source"] for r in subdomain["extra"]["source_records"]} == {
        "subfinder", "crt.sh"
    }
    architecture = build_architecture("scan-sources", db)
    assert architecture["subdomains"][0]["host"] == "api.example.com"
    assert architecture["subdomains"][0]["sources"] == ["crt.sh", "subfinder"]
    assert architecture["subdomains"][0]["alive"] is True
    assert original.description == (
        "Discovered subdomain api.example.com for example.com via passive sources "
        "(crtsh). Enumerate services, TLS certificates and application content on it."
    )
    assert original.severity.value == "info"
    assert original.confidence.value == "medium"
    assert original.status.value == "detected"
    assert original.url == "https://api.example.com/"
    legacy_evidence = next(
        evidence for evidence in original.evidence
        if getattr(evidence, "body_snippet", "") == "api.example.com (source: crtsh)"
    )
    assert legacy_evidence is original_evidence
    assert legacy_evidence.type == "dns"
    assert legacy_evidence.description == "subdomain record"

    dns_view = build_dnsdumpster("scan-sources", db)
    api_rows = [row for row in dns_view["hosts"] if row["host"] == "api.example.com"]
    assert api_rows[0]["ip"] == "203.0.113.10"
    assert api_rows[0]["alive"] is True

    # Fleet, Findings API and every report exporter consume the same stored legacy row.
    from wpsentinel.core.fleet import discover_hosts
    from wpsentinel.reporting.osv import render_osv
    from wpsentinel.reporting.report import (
        build_report, render_html, render_json, render_markdown,
    )
    from wpsentinel.reporting.sarif import render_sarif
    from wpsentinel.web import backend
    import json as _json

    assert discover_hosts("scan-sources", db) == ["api.example.com"]
    monkeypatch.setattr(backend, "get_db", lambda: db)
    endpoint_findings = backend.findings("scan-sources")["findings"]
    api_finding = next(row for row in endpoint_findings if row["id"] == original.id)
    assert api_finding["title"] == original.title
    assert api_finding["category"] == "recon"
    assert any("source:" in evidence.get("body_snippet", "")
               for evidence in api_finding["evidence"])

    report = build_report("scan-sources", db)
    report_finding = next(row for row in report["findings"] if row["id"] == original.id)
    assert report_finding["title"] == original.title
    assert report_finding["category"] == "recon"
    assert "source:" in _json.dumps(report_finding["evidence"])
    assert original.title in _json.loads(render_json(report))["findings"][0]["title"]
    assert original.title in render_markdown(report)
    assert "source:" in render_markdown(report)
    assert original.title in render_html(report)
    assert "source:" in render_html(report)
    sarif = _json.loads(render_sarif("scan-sources", db))
    sarif_finding = next(
        row for row in sarif["runs"][0]["results"]
        if row["message"]["text"] == original.title
    )
    assert "source:" in _json.dumps(sarif_finding["properties"]["evidence"])
    assert "region" not in sarif_finding["locations"][0]["physicalLocation"]
    osv = _json.loads(render_osv("scan-sources", db))
    osv_finding = next(row for row in osv if row["summary"] == original.title)
    assert osv_finding["database_specific"]["category"] == "recon"


def test_pipeline_absorbe_subfinder_sin_etapa_ni_doble_ejecucion():
    # Los perfiles estándar solo programan el agregador; el nombre viejo es alias custom.
    plan = build_plan("normal")
    names = [[item["engine"] for item in stage] for stage in plan]
    sources_stage = next(i for i, stage in enumerate(names) if "passive_sources" in stage)
    assert "subfinder" not in {name for stage in names for name in stage}
    assert names[sources_stage] == ["passive_sources"]

    custom = build_plan("custom", selected=["passive_sources", "subfinder"])
    assert custom == [[{"engine": "passive_sources"}]]
    legacy_selection = build_plan("custom", selected=["subfinder"])
    assert legacy_selection == [[{"engine": "passive_sources"}]]

    without_subfinder = build_plan("normal", excluded=["subfinder"])
    assert "passive_sources" in {
        item["engine"] for stage in without_subfinder for item in stage
    }


def test_adaptador_invoca_engine_una_vez_y_retiene_el_objeto_parseado(monkeypatch):
    # El adapter no serializa/deserializa: expone la misma instancia creada por parse.
    original = Finding(
        id="parser-object", title="subfinder: subdomain api.example.com",
        category="recon", evidence=[Evidence(
            type="dns", description="subdomain record",
            body_snippet="api.example.com (source: crtsh)",
        )],
    )
    calls = []

    def fake_run(engine, ctx):
        calls.append(ctx)
        engine.parsed_findings = [original]
        return EngineResult(
            engine="subfinder", state=EngineState.COMPLETED, findings=1,
        )

    monkeypatch.setattr(SubfinderEngine, "run", fake_run)
    ctx = SimpleNamespace(scan_config={}, is_cancelled=lambda: False)
    adapter = SubfinderSource()
    outcome = adapter.collect(ctx)

    assert len(calls) == 1
    assert outcome.error is None
    assert adapter.findings[0] is original


def test_exclusion_subfinder_omite_solo_la_fuente_local(monkeypatch):
    # Excluir el nombre legacy no vuelve a programar su engine independiente.
    monkeypatch.setattr(SubfinderEngine, "run", lambda *args: (_ for _ in ()).throw(
        AssertionError("Subfinder debe quedar excluido")
    ))
    ctx = SimpleNamespace(
        scan_config={"excluded": ["subfinder"]},
        is_cancelled=lambda: False,
    )

    outcome = SubfinderSource().collect(ctx)

    assert outcome.skipped is True
    assert outcome.records == []


def _record(source, value, raw_ref):
    return SourceRecord(
        source=source, source_tier="green",
        license="commercial use approved by the Tanda 1 source classification",
        requires_key=False, key_present=False, domain="example.com", type="subdomain",
        value=value, first_seen=None, last_seen=None, confidence=0.9, metadata={},
        evidence=[{"url": "https://source.example.test/"}], raw_ref=raw_ref,
        fetched_at="2026-10-03T00:00:00+00:00", cache_hit=False,
    )
