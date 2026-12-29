"""Pruebas offline del histórico PDNS, su normalización y deduplicación."""

import json
import threading
from types import SimpleNamespace

import pytest

from wpsentinel.core.pipeline import build_plan
from wpsentinel.engines import passive_dns
from wpsentinel.engines.base import ScanContext
from wpsentinel.engines.passive_dns import PassiveDNSEngine, available_pdns_sources
from wpsentinel.engines.sources import base as source_base
from wpsentinel.engines.sources.alienvault_otx_pdns import AlienVaultOTXPDNSSource
from wpsentinel.engines.sources.base import SourceFetchError
from wpsentinel.engines.sources.circl_pdns import CIRCLPDNSSource
from wpsentinel.engines.sources.dnslytics_pdns import DNSlyticsPDNSSource
from wpsentinel.engines.sources.mnemonic_pdns import MnemonicPDNSSource
from wpsentinel.engines.sources.passivetotal_stub import __doc__ as passivetotal_note
from wpsentinel.engines.sources.robtex_pdns import RobtexPDNSSource
from wpsentinel.engines.sources.schema import SourceRecord
from wpsentinel.engines.sources.securitytrails_stub import __doc__ as securitytrails_note
from wpsentinel.engines.sources.threatcrowd_pdns import ThreatCrowdPDNSSource
from wpsentinel.engines.sources.threatminer_pdns import ThreatMinerPDNSSource
from wpsentinel.models import EngineState
from wpsentinel.storage.database import Database
from wpsentinel.target import Target


@pytest.fixture(autouse=True)
def _entorno_offline(monkeypatch, tmp_path):
    monkeypatch.setenv("WPS_SOURCES_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("WPS_SOURCES_CACHE_TTL_SECONDS", "3600")
    monkeypatch.setattr(source_base, "_wait_source_rate", lambda *args: None)
    for name in (
        "WPS_SOURCE_OTX_API_KEY", "WPS_SOURCE_CIRCL_PDNS_USERNAME",
        "WPS_SOURCE_CIRCL_PDNS_PASSWORD", "WPS_SOURCE_DNSLYTICS_API_KEY",
        "WPS_SOURCE_ROBTEX_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize(
    ("source_type", "body", "env", "point_date"),
    [
        (MnemonicPDNSSource,
         '{"responseCode":200,"data":[{"rrtype":"a","query":"example.com.",'
         '"answer":"203.0.113.10","firstSeenTimestamp":1700000000000,'
         '"lastSeenTimestamp":1700003600000,"times":12}]}', {}, False),
        (ThreatMinerPDNSSource,
         '{"status_code":"200","status_message":"Results found.","results":[{'
         '"ip":"203.0.113.10","first_seen":"2024-01-01 00:00:00",'
         '"last_seen":"2024-02-01 00:00:00"}]}', {}, False),
        (ThreatCrowdPDNSSource,
         '{"response_code":"1","permalink":"https://www.threatcrowd.org/domain.php",'
         '"resolutions":[{"ip_address":"203.0.113.10",'
         '"last_resolved":"2024-02-01"}]}', {}, True),
        (AlienVaultOTXPDNSSource,
         '{"passive_dns":[{"hostname":"example.com","record_type":"A",'
         '"address":"203.0.113.10","first":"2024-01-01",'
         '"last":"2024-02-01"}]}', {"WPS_SOURCE_OTX_API_KEY": "fixture-key"}, False),
        (CIRCLPDNSSource,
         '{"rrtype":"A","rrname":"203.0.113.10","rdata":"example.com",'
         '"count":"3","time_first":"1700000000","time_last":"1700003600"}',
         {"WPS_SOURCE_CIRCL_PDNS_USERNAME": "fixture-user",
          "WPS_SOURCE_CIRCL_PDNS_PASSWORD": "fixture-pass"}, False),
        (DNSlyticsPDNSSource,
         '{"status":"succeed","data":{"ipv4":[{"ip":"203.0.113.10",'
         '"updatedate":"2024-02-01"}],"ipv6":[]}}',
         {"WPS_SOURCE_DNSLYTICS_API_KEY": "fixture-key"}, True),
        (RobtexPDNSSource,
         '{"rrname":"example.com","rrdata":"203.0.113.10","rrtype":"A",'
         '"time_first":1700000000,"time_last":1700003600,"count":3}',
         {"WPS_SOURCE_ROBTEX_API_KEY": "fixture-key"}, False),
    ],
)
def test_cada_fuente_pdns_normaliza_fixture_sin_red(
    source_type, body, env, point_date, monkeypatch
):
    # Cada fuente convierte su formato a owner/RRtype/RDATA común sin consultar Internet.
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    source = source_type()
    source._get_text = lambda url, **kwargs: (body, url)

    outcome = source.collect("EXAMPLE.com.")

    assert outcome.error is None
    assert len(outcome.records) == 1
    record = outcome.records[0]
    assert record["domain"] == "example.com"
    assert record["type"] == "A"
    assert record["value"] == "203.0.113.10"
    assert record["metadata"]["query_domain"] == "example.com"
    assert record["metadata"]["rrname"] == "example.com"
    assert record["license"]
    if point_date:
        assert record["metadata"]["resolution_date"]
        assert record["last_seen"] == record["metadata"]["resolution_date"]
    else:
        assert record["first_seen"]
        assert record["last_seen"]


def test_amarillas_se_saltean_sin_credenciales_y_no_consultan():
    # Las cuatro fuentes con licencia/key gate no intentan la red sin configuración.
    for source in (AlienVaultOTXPDNSSource(), CIRCLPDNSSource(),
                   DNSlyticsPDNSSource(), RobtexPDNSSource()):
        source._get_text = lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("fuente amarilla sin credenciales")
        )
        outcome = source.collect("example.com")
        assert outcome.skipped is True
        assert outcome.records == []


def test_circl_envia_header_que_prohibe_consultas_dns_activas(monkeypatch):
    # CIRCL v2 tiene resolución activa por defecto: se deshabilita explícitamente por request.
    monkeypatch.setenv("WPS_SOURCE_CIRCL_PDNS_USERNAME", "fixture-user")
    monkeypatch.setenv("WPS_SOURCE_CIRCL_PDNS_PASSWORD", "fixture-pass")
    source = CIRCLPDNSSource()
    captured = {}

    def fixture_get(url, **kwargs):
        captured.update(kwargs)
        return '{"rrtype":"A","rrname":"example.com",' \
            '"rdata":"203.0.113.10","time_first":"1700000000",' \
            '"time_last":"1700003600"}', url

    source._get_text = fixture_get
    source.fetch_raw("example.com", source.key_values(), 9999999999)

    assert captured["headers"]["dribble-disable-active-query"] == "1"


@pytest.mark.parametrize(
    ("source_type", "key_name"),
    [(DNSlyticsPDNSSource, "WPS_SOURCE_DNSLYTICS_API_KEY"),
     (RobtexPDNSSource, "WPS_SOURCE_ROBTEX_API_KEY")],
)
def test_errores_no_exponen_api_key_en_url(monkeypatch, source_type, key_name):
    # Las claves requeridas como query param se redactan si el transporte falla.
    secret = "must-not-leak-fixture-key"
    monkeypatch.setenv(key_name, secret)
    source = source_type()
    source._get_text = lambda *args, **kwargs: (_ for _ in ()).throw(
        SourceFetchError(f"transport failure containing {secret}")
    )

    outcome = source.collect("example.com")

    assert outcome.error
    assert secret not in outcome.error


def test_fuentes_rojas_son_solo_stubs_y_no_se_registran():
    # SecurityTrails y PassiveTotal no aparecen en la lista de requests activos.
    names = {source.name for source in available_pdns_sources()}
    assert "securitytrails" not in names
    assert "passivetotal" not in names
    assert "red-license stub" in securitytrails_note.lower()
    assert "red-license stub" in passivetotal_note.lower()


def test_source_record_conserva_resolucion_puntual_y_rrset_historico():
    # Intervalos van a first/last_seen; una observación puntual se conserva en metadata.
    source = DNSlyticsPDNSSource()
    record, = source._records("example.com", [{
        "rrname": "www.example.com", "rrtype": "A", "rdata": "203.0.113.10",
        "resolution_date": "2024-02-01", "evidence": [{"url": "https://provider.test"}],
    }], "/tmp/dnslytics.raw", "2026-10-03T00:00:00+00:00", True)

    assert record["domain"] == "www.example.com"
    assert record["type"] == "A"
    assert record["value"] == "203.0.113.10"
    assert record["first_seen"] is None
    assert record["last_seen"] == "2024-02-01T00:00:00+00:00"
    assert record["metadata"]["resolution_date"] == record["last_seen"]
    assert record["metadata"]["query_domain"] == "example.com"


def test_normalizador_descarta_rrtype_ajeno_ip_invalida_y_dominio_fuera_scope():
    # Solo se persisten A/AAAA válidos cuyo propietario pertenece al dominio consultado.
    source = MnemonicPDNSSource()
    records = source._records("example.com", [
        {"rrname": "example.com", "rrtype": "MX", "rdata": "mail.example.com"},
        {"rrname": "example.com", "rrtype": "A", "rdata": "not-an-ip"},
        {"rrname": "evil.example.net", "rrtype": "A", "rdata": "203.0.113.9"},
        {"rrname": "api.example.com", "rrtype": "AAAA", "rdata": "203.0.113.10"},
    ], "/tmp/fixture.raw", "2026-10-03T00:00:00+00:00", False)

    assert records == []


def test_dedup_cross_source_y_separa_intervalos_historicos():
    # La deduplicación fusiona proveedores, pero no colapsa períodos distintos.
    source_a = _record("mnemonic-pdns", "2024-01-01T00:00:00+00:00",
                       "2024-02-01T00:00:00+00:00")
    source_b = _record("robtex-pdns", "2024-01-01T00:00:00+00:00",
                       "2024-02-01T00:00:00+00:00")
    another_period = _record("threatminer-pdns", "2025-01-01T00:00:00+00:00",
                             "2025-02-01T00:00:00+00:00")
    groups = PassiveDNSEngine._deduplicate_records(
        "example.com", [source_a, source_b, another_period]
    )

    assert len(groups) == 2
    merged = next(group for identity, group in groups.items() if identity[3].startswith("2024"))
    assert merged["sources"] == {"mnemonic-pdns", "robtex-pdns"}
    assert len(merged["records"]) == 2


def test_agregador_persiste_una_finding_por_observacion_unica(tmp_path, monkeypatch):
    # Dos fuentes que reportan la misma resolución producen una Finding con ambas evidencias.
    db = Database(str(tmp_path / "pdns.db"))
    db.create_scan("pdns-scan", "https://example.com", "example.com", "https", "normal")
    db.save_target({"scan_id": "pdns-scan", "host": "example.com", "authorized": False})

    class FixtureSource:
        def __init__(self, name):
            self.name = name

        def collect(self, domain):
            record = _record(self.name, "2024-01-01T00:00:00+00:00",
                             "2024-02-01T00:00:00+00:00")
            return source_base.SourceOutcome(records=[record])

    monkeypatch.setattr(passive_dns, "available_pdns_sources", lambda: [
        FixtureSource("mnemonic-pdns"), FixtureSource("robtex-pdns")
    ])
    target = Target(raw="https://example.com").normalize()
    ctx = ScanContext("pdns-scan", target, "normal", {}, threading.Event(), db, {})

    result = PassiveDNSEngine().run(ctx)
    findings = db.list_findings("pdns-scan")

    assert result.state is EngineState.COMPLETED
    assert result.findings == 1
    assert len(findings) == 1
    assert findings[0]["category"] == "passive-dns"
    assert findings[0]["extra"]["value"] == "203.0.113.10"
    assert findings[0]["extra"]["sources"] == ["mnemonic-pdns", "robtex-pdns"]
    assert len(findings[0]["extra"]["source_records"]) == 2


def test_pipeline_pdns_se_ejecuta_despues_de_fuentes_tanda_1():
    # El histórico PDNS queda en una etapa independiente y posterior a Tanda 1.
    plan = build_plan("normal")
    stages = [[item["engine"] for item in stage] for stage in plan]
    pdns_stage = next(i for i, stage in enumerate(stages) if "passive_dns" in stage)
    sources_stage = next(i for i, stage in enumerate(stages) if "passive_sources" in stage)
    assert pdns_stage > sources_stage
    assert all("subfinder" not in stage for stage in stages)

    custom = build_plan("custom", selected=["passive_dns", "passive_sources", "subfinder"])
    assert custom == [
        [{"engine": "passive_sources"}],
        [{"engine": "passive_dns"}],
    ]

    passive_dns_only = build_plan("custom", selected=["passive_dns"])
    assert passive_dns_only == [[{"engine": "passive_dns"}]]
    assert all(stage for stage in passive_dns_only)


def _record(source, first_seen, last_seen):
    return SourceRecord(
        source=source, source_tier="green", license="Tanda 2 green classification",
        requires_key=False, key_present=False, domain="example.com", type="A",
        value="203.0.113.10", first_seen=first_seen, last_seen=last_seen,
        confidence=0.8, metadata={"query_domain": "example.com", "rrname": "example.com"},
        evidence=[{"url": "https://provider.example.test/pdns"}],
        raw_ref=f"/tmp/{source}.raw", fetched_at="2026-10-03T00:00:00+00:00",
        cache_hit=False,
    )
