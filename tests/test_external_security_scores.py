"""Pruebas offline del contrato, agregación y reporte de scores externos."""

import base64
import json
import threading
from types import SimpleNamespace

import pytest

from wpsentinel.engines import passive_sources
from wpsentinel.engines.base import ScanContext
from wpsentinel.engines.passive_sources import PassiveSourcesEngine
from wpsentinel.engines.sources import base as source_base
from wpsentinel.engines.sources.base import SourceBase, SourceOutcome, SourceSkip
from wpsentinel.engines.sources.hardenize import HardenizeSource
from wpsentinel.engines.sources.mozilla_observatory import MozillaObservatorySource
from wpsentinel.engines.sources.schema import SourceRecord
from wpsentinel.engines.sources.webpagetest import WebPageTestSource
from wpsentinel.models import EngineResult, EngineState, Finding
from wpsentinel.net import HttpResult
from wpsentinel.reporting.report import (
    build_report,
    render_html,
    render_json,
    render_markdown,
)
from wpsentinel.storage.database import Database
from wpsentinel.target import Target


@pytest.fixture(autouse=True)
def _source_test_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("WPS_SOURCES_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("WPS_SOURCES_CACHE_TTL_SECONDS", "3600")
    source_base._last_request.clear()
    for key in (
        "WPS_SOURCE_WEBPAGETEST_API_KEY",
        "WPS_SOURCE_HARDENIZE_USERNAME",
        "WPS_SOURCE_HARDENIZE_PASSWORD",
        "WPS_SOURCE_HARDENIZE_ORG",
    ):
        monkeypatch.delenv(key, raising=False)


def _http_response(url, body, *, status=200, error=None):
    return SimpleNamespace(
        error=error,
        status_code=status,
        body=body,
        final_url=url,
    )


@pytest.fixture
def score_db(tmp_path):
    db = Database(str(tmp_path / "scores.db"))
    yield db
    db.close()


class _SiteScoreFixture(SourceBase):
    name = "fixture-site-score"
    record_mode = "site_score"

    def fetch_raw(self, domain, keys, deadline):
        return '{"grade":"A+","score":105}', [{
            "grade": "A+",
            "score": 105,
            "metadata": {"metric": "fixture"},
        }]


def test_source_record_site_score_normaliza_dominio_raiz_y_score():
    """El modo site_score conserva la raíz, sin forzar hostname_in_scope."""
    record, = _SiteScoreFixture().collect("EXAMPLE.com.").records

    assert record["domain"] == "example.com"
    assert record["type"] == "site_security_score"
    assert record["value"] == "A+"
    assert record["metadata"]["score"] == 105
    assert record["metadata"]["metric"] == "fixture"
    assert record["raw_ref"].endswith(".raw")


def test_mozilla_observatory_usa_post_compartido_y_normaliza_el_grade(monkeypatch):
    """La v2 usa POST scan y guarda score/grade como record, nunca como finding."""
    calls = []
    payload = {
        "id": 53494870,
        "grade": "A+",
        "score": 105,
        "algorithm_version": 4,
        "scanned_at": "2026-10-04T12:00:00Z",
        "status_code": 200,
        "tests_passed": 10,
        "tests_failed": 0,
        "tests_quantity": 10,
        "details_url": "https://developer.mozilla.org/en-US/observatory/analyze?host=example.com",
    }

    def fake_request(url, **kwargs):
        calls.append((url, kwargs))
        return _http_response(url, json.dumps(payload))

    monkeypatch.setattr(source_base, "request", fake_request)
    outcome = MozillaObservatorySource().collect("EXAMPLE.com.")

    assert outcome.error is None
    assert len(outcome.records) == 1
    record, = outcome.records
    assert record["source"] == "mozilla-http-observatory"
    assert record["domain"] == "example.com"
    assert record["type"] == "site_security_score"
    assert record["value"] == "A+"
    assert record["metadata"]["score"] == 105
    assert record["metadata"]["tests_passed"] == 10
    assert len(calls) == 1
    url, request = calls[0]
    assert url.endswith("/api/v2/scan")
    assert request["method"] == "POST"
    assert request["params"] == {"host": "example.com"}
    assert 0 < request["timeout"] <= 10


def test_mozilla_cooldown_es_un_minuto_por_host_no_global(monkeypatch):
    """El límite 1/minuto de Observatory se aplica al host consultado."""
    now = {"value": 100.0}
    monkeypatch.setattr(source_base.time, "monotonic", lambda: now["value"])

    source_base._wait_source_rate(
        "mozilla-http-observatory", 60.0, 110.0, "mozilla-http-observatory:site-a"
    )
    now["value"] = 101.0
    source_base._wait_source_rate(
        "mozilla-http-observatory", 60.0, 110.0, "mozilla-http-observatory:site-b"
    )
    with pytest.raises(SourceSkip, match="rate limit"):
        source_base._wait_source_rate(
            "mozilla-http-observatory", 60.0, 110.0, "mozilla-http-observatory:site-a"
        )


def test_webpagetest_salta_sin_api_key_sin_emitir_request(monkeypatch):
    """Una fuente amarilla sin key queda skipped y no intenta conectarse."""
    monkeypatch.setattr(
        source_base,
        "request",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("WebPageTest no debe consultarse sin API key")
        ),
    )

    outcome = WebPageTestSource().collect("example.com")

    assert outcome.skipped is True
    assert outcome.records == []
    assert "missing key env" in outcome.error


def test_webpagetest_lighthouse_best_practices_se_etiqueta_como_metrica_propia():
    """Un score Lighthouse no se presenta como el grade propio de headers."""
    from wpsentinel.engines.sources.webpagetest import _security_metric

    metric, grade, score = _security_metric({
        "lighthouse": {"categories": {"best-practices": {"score": 0.91}}}
    })

    assert metric == "lighthouse_best_practices"
    assert grade is None
    assert score == 91.0


def test_webpagetest_post_poll_y_resultado_de_seguridad(monkeypatch):
    """WebPageTest se consulta por transporte común y conserva su score externo."""
    monkeypatch.setenv("WPS_SOURCE_WEBPAGETEST_API_KEY", "wpt-test-key")
    calls = []
    submit = {"statusCode": 200, "data": {
        "testId": "260100_TEST_abc123",
        "userUrl": "https://www.webpagetest.org/result/260100_TEST_abc123/",
    }}
    status = {"statusCode": 200, "data": {"statusCode": 200, "statusText": "Test Complete"}}
    result = {"statusCode": 200, "data": {
        "securityScore": {"grade": "A", "score": 92},
        "completed": 1791115200,
    }}
    responses = iter((submit, status, result))

    def fake_request(url, **kwargs):
        calls.append((url, kwargs))
        return _http_response(url, json.dumps(next(responses)))

    monkeypatch.setattr(source_base, "request", fake_request)
    outcome = WebPageTestSource().collect("example.com")

    assert outcome.error is None
    record, = outcome.records
    assert record["type"] == "site_security_score"
    assert record["value"] == "A"
    assert record["metadata"]["metric"] == "webpagetest_security"
    assert record["metadata"]["score"] == 92.0
    submit_url, submit_request = calls[0]
    assert submit_url.endswith("/runtest.php")
    assert submit_request["method"] == "POST"
    assert submit_request["headers"]["X-WPT-API-KEY"] == "wpt-test-key"
    assert submit_request["params"]["private"] == "1"
    assert [call[0].rsplit("/", 1)[-1] for call in calls[1:]] == [
        "testStatus.php", "jsonResult.php",
    ]


def test_webpagetest_pendiente_supera_timeout_y_se_salta_sin_excepcion(monkeypatch):
    """Un test WPT que no termina dentro del deadline no bloquea el scan."""
    monkeypatch.setenv("WPS_SOURCE_WEBPAGETEST_API_KEY", "wpt-test-key")
    clock = {"value": 0.0}

    def monotonic():
        clock["value"] += 1.0
        return clock["value"]

    def fake_request_text(self, url, **kwargs):
        if url.endswith("runtest.php"):
            return json.dumps({"statusCode": 200, "data": {"testId": "id-1"}}), url
        return json.dumps({"statusCode": 200, "data": {
            "statusCode": 101, "statusText": "Test pending",
        }}), url

    monkeypatch.setattr("wpsentinel.engines.sources.webpagetest.time.monotonic", monotonic)
    monkeypatch.setattr("wpsentinel.engines.sources.webpagetest.time.sleep", lambda _delay: None)
    monkeypatch.setattr(WebPageTestSource, "_request_text", fake_request_text)

    with pytest.raises(SourceSkip, match="did not complete"):
        WebPageTestSource().fetch_raw(
            "example.com", {"WPS_SOURCE_WEBPAGETEST_API_KEY": "wpt-test-key"}, deadline=5.0
        )


def test_hardenize_salta_sin_credenciales_y_no_consulta(monkeypatch):
    """Hardenize amarillo sin usuario/password omite el provider limpiamente."""
    monkeypatch.setenv("WPS_SOURCE_HARDENIZE_ORG", "example-org")
    monkeypatch.setattr(
        source_base,
        "request",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("Hardenize no debe consultarse sin Basic credentials")
        ),
    )

    outcome = HardenizeSource().collect("example.com")

    assert outcome.skipped is True
    assert outcome.records == []
    assert "missing key env" in outcome.error


def test_hardenize_usa_basic_auth_y_normaliza_el_report_card(monkeypatch):
    """El adapter lee el report card existente y nunca serializa las credenciales."""
    monkeypatch.setenv("WPS_SOURCE_HARDENIZE_ORG", "example-org")
    monkeypatch.setenv("WPS_SOURCE_HARDENIZE_USERNAME", "service-user")
    monkeypatch.setenv("WPS_SOURCE_HARDENIZE_PASSWORD", "service-password")
    calls = []
    payload = {"grade": "B", "score": 78, "status": "complete", "assessedAt": "2026-10-04"}

    def fake_request(url, **kwargs):
        calls.append((url, kwargs))
        return _http_response(url, json.dumps(payload))

    monkeypatch.setattr(source_base, "request", fake_request)
    outcome = HardenizeSource().collect("example.com")

    assert outcome.error is None
    record, = outcome.records
    assert record["type"] == "site_security_score"
    assert record["domain"] == "example.com"
    assert record["value"] == "B"
    assert record["metadata"]["score"] == 78.0
    url, request = calls[0]
    assert url.endswith("/org/example-org/reportCards/example.com")
    assert request["method"] == "GET"
    assert request["headers"]["Authorization"] == "Basic " + base64.b64encode(
        b"service-user:service-password"
    ).decode("ascii")
    assert "service-password" not in json.dumps(record)


def test_hardenize_report_card_sin_grade_queda_como_referencia_no_inventa_score(monkeypatch):
    """Una tarjeta cualitativa se conserva como tal, sin fabricar una nota numérica."""
    monkeypatch.setenv("WPS_SOURCE_HARDENIZE_ORG", "example-org")
    monkeypatch.setenv("WPS_SOURCE_HARDENIZE_USERNAME", "service-user")
    monkeypatch.setenv("WPS_SOURCE_HARDENIZE_PASSWORD", "service-password")
    payload = {"reportCard": {
        "available": True,
        "timestamp": "2026-10-04T12:00:00Z",
        "sections": [{"items": [
            {"status": "good"}, {"status": "good"}, {"status": "warning"},
        ]}],
    }}
    monkeypatch.setattr(
        source_base,
        "request",
        lambda url, **_kwargs: _http_response(url, json.dumps(payload)),
    )

    outcome = HardenizeSource().collect("example.com")

    assert outcome.error is None
    record, = outcome.records
    assert record["value"] == "report card"
    assert record["metadata"]["score"] is None
    assert record["metadata"]["item_status_counts"] == {"good": 2, "warning": 1}


def test_mozilla_timeout_queda_contenido_en_source_outcome(monkeypatch):
    """El timeout del transporte compartido se vuelve error de una fuente, no excepción."""
    monkeypatch.setattr(source_base, "request", lambda url, **_kwargs: _http_response(
        url, "", status=None, error="timeout"
    ))

    outcome = MozillaObservatorySource().collect("example.com")

    assert outcome.records == []
    assert outcome.error.startswith("SourceFetchError:")


def _score_record():
    return {
        "source": "mozilla-http-observatory",
        "source_tier": "green",
        "license": "public API",
        "requires_key": False,
        "key_present": False,
        "domain": "example.com",
        "type": "site_security_score",
        "value": "A+",
        "first_seen": None,
        "last_seen": "2026-10-04T12:00:00Z",
        "confidence": 1.0,
        "metadata": {
            "metric": "http_observatory_v2",
            "grade": "A+",
            "score": 105,
            "scanned_at": "2026-10-04T12:00:00Z",
            "details_url": "https://developer.mozilla.org/en-US/observatory/analyze?host=example.com",
        },
        "evidence": [{"url": "https://observatory-api.mdn.mozilla.net/api/v2/scan"}],
        "raw_ref": "/private/cache/mozilla.raw",
        "fetched_at": "2026-10-04T12:00:00Z",
        "cache_hit": False,
    }


def test_score_record_va_a_stats_del_agregador_y_no_a_findings(score_db, tmp_path, monkeypatch):
    """El agregador particiona scores globales y no los convierte en Findings."""
    db = score_db
    db.create_scan("score-scan", "https://example.com", "example.com", "https", "quick")
    db.save_target({"scan_id": "score-scan", "host": "example.com", "authorized": False})
    ctx = ScanContext(
        "score-scan", Target(raw="https://example.com").normalize(), "quick", {},
        threading.Event(), db, {},
    )

    class ScoreSource:
        name = "mozilla-http-observatory"
        record_mode = "site_score"

        def collect(self, _domain):
            return SourceOutcome(records=[_score_record()])

    class SubfinderFixture:
        name = "subfinder"
        findings = []

        def collect(self, _ctx):
            return SourceOutcome()

    monkeypatch.setattr(passive_sources, "available_sources", lambda: [ScoreSource()])
    monkeypatch.setattr(passive_sources, "SubfinderSource", SubfinderFixture)
    monkeypatch.setattr(passive_sources, "get_config", lambda: SimpleNamespace(
        work_dir=tmp_path / "work"
    ))
    result = PassiveSourcesEngine().run(ctx)
    persisted = db.get_engine_result("score-scan", "passive_sources")

    assert result.state == EngineState.COMPLETED
    assert result.findings == 0
    assert db.list_findings("score-scan") == []
    assert persisted["stats"]["external_security_scores"][0]["value"] == "A+"
    assert "raw_ref" not in persisted["stats"]["external_security_scores"][0]


def test_score_renderizado_separado_de_findings_en_json_markdown_y_html(score_db):
    """Los grades externos aparecen en su sección de referencia, nunca como findings."""
    db = score_db
    db.create_scan("score-report", "https://example.com", "example.com", "https", "quick")
    engine_result = EngineResult(
        engine="passive_sources",
        scan_id="score-report",
        state=EngineState.COMPLETED,
        stats={
            "subdomains": 0,
            "sources": 1,
            "external_security_scores": [_score_record()],
            "external_security_score_sources": [{
                "source": "mozilla-http-observatory", "status": "ok", "reason": None,
            }],
        },
    )
    db.upsert_engine_result("score-report", engine_result)
    local = Finding(
        scan_id="score-report",
        title="Security header Content-Security-Policy: absent",
        severity="high",
        category="security-header",
        extra={"header": "Content-Security-Policy", "header_state": "absent"},
    )
    db.add_finding("score-report", local.to_dict())

    report = build_report("score-report", db)
    json_report = json.loads(render_json(report))
    markdown = render_markdown(report)
    html = render_html(report)

    assert len(json_report["findings"]) == 1
    assert json_report["findings"][0]["title"] == local.title
    assert json_report["external_security_scores_reference_only"] is True
    assert json_report["external_security_scores"][0]["grade"] == "A+"
    assert json_report["external_security_scores"][0]["reference_only"] is True
    assert sum(json_report["risk"]["counts"].values()) == 1
    assert json_report["risk"]["top"][0]["title"] == local.title
    assert not {"severity", "priority_score", "priority_band", "cve"}.intersection(
        json_report["external_security_scores"][0]
    )
    assert "external_security_scores" not in json_report["engines"][0]["stats"]
    assert "External security scoring (reference only; not findings)" in markdown
    assert "A+" in markdown.split("## Findings", 1)[0]
    assert "A+" not in markdown.split("## Findings", 1)[1]
    assert 'id="external-security-scores"' in html
    findings_html = html.split("<h2>Vulnerabilities", 1)[1]
    assert "A+" not in findings_html
    assert "A+" in html.split("<h2>Vulnerabilities", 1)[0]
