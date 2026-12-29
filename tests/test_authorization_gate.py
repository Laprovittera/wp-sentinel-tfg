"""Pruebas del cierre de autorización para cualquier camino de ejecución."""

import asyncio
import threading

import pytest
from fastapi import HTTPException

from wpsentinel.core.scheduler import Scheduler
from wpsentinel.engines.base import BaseEngine, ScanContext
from wpsentinel.models import EngineResult, EngineState
from wpsentinel.storage.database import Database
from wpsentinel.target import Target, build_target


class _FakeDb:
    def __init__(self):
        self.engine_results = {}
        self.logs = []
        self.scan_updates = []

    def update_scan(self, scan_id, **fields):
        self.scan_updates.append((scan_id, fields))

    def upsert_engine_result(self, scan_id, result):
        self.engine_results[result.engine] = result

    def add_log(self, scan_id, message, **kwargs):
        self.logs.append((scan_id, message, kwargs))


class _FakeEngine:
    def __init__(self, name, requires_authorization, calls):
        self.name = name
        self.requires_authorization = requires_authorization
        self.calls = calls

    def run(self, ctx):
        self.calls.append(self.name)
        result = EngineResult(engine=self.name, scan_id=ctx.scan_id)
        result.state = EngineState.COMPLETED
        return result


def _scheduler(profile, authorized, monkeypatch):
    from wpsentinel.core import scheduler as scheduler_module

    calls = []
    engines = {
        "active_probe": _FakeEngine("active_probe", True, calls),
        "passive_osint": _FakeEngine("passive_osint", False, calls),
    }
    monkeypatch.setattr(scheduler_module, "get_engine", engines.__getitem__)
    db = _FakeDb()
    target = Target(raw="https://example.test", authorized=authorized).normalize()
    ctx = ScanContext(
        scan_id="gate-test", target=target, profile=profile,
        scan_config={"authorized": authorized}, cancel_event=threading.Event(),
        db=db, engine_outputs={},
    )
    scheduler = Scheduler(
        ctx, "custom", selected=["active_probe", "passive_osint"])
    return scheduler, calls, db


def test_motor_activo_no_corre_y_pasivo_si_sin_autorizacion(monkeypatch):
    # Sin confirmación, un activo se omite con estado registrado y OSINT sí corre.
    scheduler, calls, db = _scheduler("custom", False, monkeypatch)

    results = scheduler.run()

    assert calls == ["passive_osint"]
    assert results["active_probe"].state == EngineState.SKIPPED
    assert "authorization not confirmed" in results["active_probe"].summary
    assert db.engine_results["active_probe"].state == EngineState.SKIPPED


def test_motor_activo_sigue_corriendo_con_autorizacion_explicita(monkeypatch):
    # Con autorización explícita se conserva la ejecución activa habitual.
    scheduler, calls, _ = _scheduler("custom", True, monkeypatch)

    results = scheduler.run()

    assert set(calls) == {"active_probe", "passive_osint"}
    assert results["active_probe"].state == EngineState.COMPLETED


def test_clasificacion_es_fail_closed_y_subfinder_es_pasivo():
    # Un engine nuevo exige autorización salvo declaración pasiva explícita.
    from wpsentinel.engines.dnsrecon import DnsreconEngine
    from wpsentinel.engines.subfinder import SubfinderEngine

    assert BaseEngine.requires_authorization is True
    assert DnsreconEngine.requires_authorization is True
    assert SubfinderEngine.requires_authorization is False


def test_orquestador_no_llama_resolve_sin_autorizacion(monkeypatch):
    # Un scan pasivo no llama al preflight DNS/HTTP del objetivo.
    import wpsentinel.core.orchestrator as orchestrator_module
    from wpsentinel.core.orchestrator import ScanRunner

    db = Database(":memory:")
    db.create_scan("passive", "https://example.test", "example.test", "https", "custom")
    runner = ScanRunner(db, "passive")
    target = build_target("https://example.test", authorized=False)
    calls = []
    scheduler_authorizations = []
    monkeypatch.setattr("wpsentinel.core.orchestrator.build_target",
                        lambda *args, **kwargs: target)
    monkeypatch.setattr(runner, "_resolve", lambda *args, **kwargs: calls.append("resolve"))

    class FakeScheduler:
        def __init__(self, ctx, *args, **kwargs):
            scheduler_authorizations.append(ctx.scan_config["authorized"])

        def run(self):
            return {}

    monkeypatch.setattr(orchestrator_module, "Scheduler", FakeScheduler)

    # Un config auxiliar tampoco puede elevar una autorización denegada.
    runner._run("https://example.test", "custom", ["nmap"], [], False, None,
                {"authorized": True})

    assert calls == []
    assert scheduler_authorizations == [False]
    assert db.get_target("passive")["authorized"] is False
    assert db.get_target("passive")["dns_ips"] == []


def test_scan_autorizado_conserva_preflight_y_scheduler(monkeypatch):
    # Con true explícito se conserva el preflight y el flujo normal del scheduler.
    import wpsentinel.core.orchestrator as orchestrator_module
    from wpsentinel.core.orchestrator import ScanRunner

    db = Database(":memory:")
    db.create_scan("authorized", "https://example.test", "example.test", "https", "custom")
    runner = ScanRunner(db, "authorized")
    resolved = []
    scheduler_auth = []
    monkeypatch.setattr(runner, "_resolve",
                        lambda ctx, target: resolved.append(target.authorized))

    class FakeScheduler:
        def __init__(self, ctx, *args, **kwargs):
            scheduler_auth.append(ctx.scan_config["authorized"])

        def run(self):
            return {}

    monkeypatch.setattr(orchestrator_module, "Scheduler", FakeScheduler)
    runner._run("https://example.test", "custom", ["active_probe"], [],
                True, None, {})

    assert resolved == [True]
    assert scheduler_auth == [True]
    assert db.get_target("authorized")["authorized"] is True


def test_resolve_no_autorizado_no_hace_dns_ni_http(monkeypatch):
    # La propia función de preflight también falla cerrada si alguien la invoca directo.
    import wpsentinel.core.orchestrator as orchestrator_module
    from wpsentinel.core.orchestrator import ScanRunner

    calls = []
    monkeypatch.setattr(orchestrator_module.socket, "getaddrinfo",
                        lambda *a, **k: calls.append("dns"))
    monkeypatch.setattr(orchestrator_module, "request",
                        lambda *a, **k: calls.append("http"))
    runner = ScanRunner(_FakeDb(), "noauth")
    target = build_target("https://example.test", authorized=False)

    runner._resolve(None, target)

    assert calls == []


def test_dnsdumpster_no_hace_enriquecimiento_vivo_sin_autorizacion(tmp_path, monkeypatch):
    # La pestaña Architecture no resuelve hosts ni consulta ASN en modo pasivo.
    from wpsentinel.core import surface

    db = Database(tmp_path / "dnsdumpster.db")
    db.create_scan("passive", "https://example.test", "example.test", "https", "normal")
    db.save_target({"scan_id": "passive", "host": "example.test", "authorized": False})
    calls = []

    def unexpected_lookup(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("se intentó resolver o enriquecer un host sin autorización")

    monkeypatch.setattr(surface, "_resolve_a", unexpected_lookup)
    monkeypatch.setattr(surface, "_resolve_ptr", unexpected_lookup)
    monkeypatch.setattr(surface, "_asn_for", unexpected_lookup)

    data = surface.build_dnsdumpster("passive", db)

    assert data["host"] == "example.test"
    assert calls == []


class _FakeSettings:
    def get(self, key, default=None):
        return default

    def get_secret(self, key):
        return None


class _FakeOrchestrator:
    def __init__(self):
        self.calls = []

    def start_scan(self, target, **kwargs):
        self.calls.append((target, kwargs))
        return "scan-id"


def test_api_sin_flag_degrada_a_solo_pasivo(monkeypatch):
    # Campo ausente, nulo o vacío significa false; el perfil normal se degrada.
    from wpsentinel.web import backend

    orchestrator = _FakeOrchestrator()
    monkeypatch.setattr(backend, "get_orchestrator", lambda: orchestrator)
    monkeypatch.setattr(backend, "get_settings", lambda: _FakeSettings())

    for auth_field in ({}, {"authorized": None}, {"authorized": ""},
                       {"authorized": "true"}, {"authorized": 1}):
        payload = {"target": "example.test", "profile": "normal", **auth_field}
        asyncio.run(backend.start_scan(payload))
        assert orchestrator.calls[-1][1]["authorized"] is False


def test_api_rechaza_seleccion_custom_solo_activa(monkeypatch):
    # La API explica el rechazo en vez de iniciar un scan activo sin confirmación.
    from wpsentinel.web import backend

    orchestrator = _FakeOrchestrator()
    monkeypatch.setattr(backend, "get_orchestrator", lambda: orchestrator)
    monkeypatch.setattr(backend, "get_settings", lambda: _FakeSettings())

    with pytest.raises(HTTPException) as exc:
        asyncio.run(backend.start_scan({
            "target": "example.test", "profile": "custom", "engines": ["dnsrecon"]
        }))

    assert exc.value.status_code == 400
    assert "authorization required" in exc.value.detail
    assert orchestrator.calls == []


def test_api_autorizada_preserva_el_flag_true(monkeypatch):
    # Una autorización booleana explícita sigue pasando intacta al orquestador.
    from wpsentinel.web import backend

    orchestrator = _FakeOrchestrator()
    monkeypatch.setattr(backend, "get_orchestrator", lambda: orchestrator)
    monkeypatch.setattr(backend, "get_settings", lambda: _FakeSettings())

    asyncio.run(backend.start_scan({
        "target": "example.test", "profile": "normal", "authorized": True
    }))

    assert orchestrator.calls[0][1]["authorized"] is True


def test_api_permita_custom_pasivo_sin_autorizacion(monkeypatch):
    # Una selección solo pasiva continúa disponible sin habilitar motores activos.
    from wpsentinel.web import backend

    orchestrator = _FakeOrchestrator()
    monkeypatch.setattr(backend, "get_orchestrator", lambda: orchestrator)
    monkeypatch.setattr(backend, "get_settings", lambda: _FakeSettings())

    asyncio.run(backend.start_scan({
        "target": "example.test", "profile": "custom", "engines": ["subfinder"]
    }))

    assert orchestrator.calls[0][1]["authorized"] is False


def test_cli_autoriza_solo_con_confirmacion_explicita():
    # El CLI también niega por defecto y conserva el antiguo flag como alias explícito.
    from wpsentinel.cli import build_parser

    parser = build_parser()
    assert parser.parse_args(["scan", "example.test"]).authorized is False
    assert parser.parse_args(["scan", "example.test", "--authorized"]).authorized is True
    assert parser.parse_args(["scan", "example.test", "--assume-authorized"]).authorized is True
