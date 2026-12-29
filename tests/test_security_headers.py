"""Pruebas del evaluador puro y de la consolidación de security headers."""

import threading

import pytest

from wpsentinel.core.priority import compute_priority
from wpsentinel.engines import custom_wp, hardening
from wpsentinel.engines.base import ScanContext
from wpsentinel.engines.custom_wp import CustomWpEngine
from wpsentinel.engines.hardening import HardeningEngine
from wpsentinel.engines.security_headers import (
    HSTS_MIN_MAX_AGE,
    OWASP_SECURE_HEADERS_REFERENCE,
    evaluate_security_headers,
)
from wpsentinel.models import Finding
from wpsentinel.net import HttpResult
from wpsentinel.target import Target

VALID_VALUES = {
    "Strict-Transport-Security": f"max-age={HSTS_MIN_MAX_AGE}; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'self'",
    "X-Frame-Options": "SAMEORIGIN",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(self)",
}

MALCONFIGURED_VALUES = {
    "Strict-Transport-Security": f"max-age={HSTS_MIN_MAX_AGE - 1}",
    "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'",
    "X-Frame-Options": "ALLOW-FROM https://example.test",
    "X-Content-Type-Options": "nosniff, invalid",
    "Referrer-Policy": "unsafe-url",
    "Permissions-Policy": "camera=(*)",
}

EXPECTED_SEVERITY = {
    "Strict-Transport-Security": "high",
    "Content-Security-Policy": "high",
    "X-Frame-Options": "medium",
    "X-Content-Type-Options": "low",
    "Referrer-Policy": "low",
    "Permissions-Policy": "low",
}


def _response(headers=None, *, status=200, body=""):
    return HttpResult(
        ok=status < 400,
        status_code=status,
        headers=headers or {},
        body=body,
        final_url="https://example.test/",
    )


def _context():
    class LogDatabase:
        @staticmethod
        def add_log(*_args, **_kwargs):
            pass

    target = Target(raw="https://example.test/").normalize()
    target.is_wordpress = True
    target.fingerprint["is_wordpress"] = True
    return ScanContext(
        scan_id="headers-test",
        target=target,
        profile="quick",
        scan_config={"authorized": True},
        cancel_event=threading.Event(),
        db=LogDatabase(),
        engine_outputs={},
    )


@pytest.mark.parametrize("header", VALID_VALUES)
@pytest.mark.parametrize("state", ("present", "absent", "malconfigured"))
def test_evaluador_emite_un_finding_por_header_y_estado(header, state):
    """Cada respuesta produce exactamente un registro por cada security header."""
    value = {
        "present": VALID_VALUES[header],
        "malconfigured": MALCONFIGURED_VALUES[header],
    }.get(state)
    response = _response({header: value} if value is not None else {})

    findings = evaluate_security_headers(response, "https://example.test/")
    header_findings = [finding for finding in findings if finding.category == "security-header"]
    selected = [finding for finding in header_findings if finding.extra["header"] == header]

    assert len(header_findings) == 6
    assert len(selected) == 1
    finding = selected[0]
    assert finding.extra["header_state"] == state
    assert finding.severity.value == ("info" if state == "present" else EXPECTED_SEVERITY[header])
    assert finding.remediation
    assert finding.cve == []
    assert finding.references == [OWASP_SECURE_HEADERS_REFERENCE]


def test_hsts_un_anio_es_malconfigurado_y_un_anio_exacto_es_valido():
    """El umbral aprobado es inclusivo en 31.536.000 segundos."""
    valid = evaluate_security_headers(
        _response({"Strict-Transport-Security": f"max-age={HSTS_MIN_MAX_AGE}"}),
        "https://example.test/",
    )
    invalid = evaluate_security_headers(
        _response({"Strict-Transport-Security": f"max-age={HSTS_MIN_MAX_AGE - 1}"}),
        "https://example.test/",
    )

    assert next(f for f in valid if f.extra.get("header") == "Strict-Transport-Security").extra[
        "header_state"
    ] == "present"
    assert next(f for f in invalid if f.extra.get("header") == "Strict-Transport-Security").extra[
        "header_state"
    ] == "malconfigured"


def test_header_findings_usan_compute_priority_por_severidad_sin_cve():
    """La prioridad canónica usa el fallback de severidad para estos findings sin CVE."""
    findings = evaluate_security_headers(_response(), "https://example.test/")
    priorities = {
        finding.extra["header"]: compute_priority(finding.to_dict())
        for finding in findings
        if finding.category == "security-header"
    }

    assert priorities == {
        "Strict-Transport-Security": (700, "HIGH"),
        "Content-Security-Policy": (700, "HIGH"),
        "X-Frame-Options": (500, "MEDIUM"),
        "X-Content-Type-Options": (300, "LOW"),
        "Referrer-Policy": (300, "LOW"),
        "Permissions-Policy": (300, "LOW"),
    }


def test_evaluador_es_puro_y_no_intenta_hacer_http(monkeypatch):
    """El evaluador solo consume HttpResult y no abre conexiones propias."""

    def forbidden_request(*_args, **_kwargs):
        raise AssertionError("el evaluador no debe emitir requests")

    monkeypatch.setattr("wpsentinel.net.request", forbidden_request)
    findings = evaluate_security_headers(_response(VALID_VALUES), "https://example.test/")

    assert len([finding for finding in findings if finding.category == "security-header"]) == 6


def test_customwp_reusa_root_conserva_cors_cookies_y_no_duplica_headers(monkeypatch):
    """CustomWp conserva CORS/cookies y delega todos los headers a una única fuente."""
    ctx = _context()
    base = ctx.target.base_url
    response_headers = {
        **VALID_VALUES,
        "access-control-allow-origin": "*",
        "set-cookie": "wordpress_logged_in_test=1; Secure; HttpOnly; SameSite=Lax",
        "server": "nginx/1.24",
    }
    root = _response(response_headers, body="wp-content")
    custom_wp_root_requests = []
    evaluated_responses = []
    original_evaluator = custom_wp.evaluate_security_headers

    def fake_get(url, **_kwargs):
        if url == base:
            return root
        return _response({}, status=404)

    def custom_wp_get(url, **_kwargs):
        if url == base:
            custom_wp_root_requests.append(url)
            return root
        return _response({}, status=404)

    def fake_request(url, **_kwargs):
        return _response({}, status=404)

    def capture_evaluator(result, url):
        evaluated_responses.append(result)
        return original_evaluator(result, url)

    monkeypatch.setattr(custom_wp, "get", custom_wp_get)
    monkeypatch.setattr(custom_wp, "request", fake_request)
    monkeypatch.setattr(custom_wp, "evaluate_security_headers", capture_evaluator)
    monkeypatch.setattr(hardening, "get", fake_get)
    monkeypatch.setattr(hardening, "request", fake_request)

    custom_result = CustomWpEngine().run_checks(ctx)
    hardening_result = HardeningEngine().run_checks(ctx)
    combined = custom_result.findings + hardening_result.findings
    security_findings = [finding for finding in combined if finding.category == "security-header"]
    header_names = [finding.extra["header"] for finding in security_findings]

    assert custom_wp_root_requests == [base]
    assert evaluated_responses == [root]
    assert len(security_findings) == 6
    assert len(set(header_names)) == 6
    assert {finding.extra["header_state"] for finding in security_findings} == {"present"}
    assert any(f.category == "cors" for f in custom_result.findings)
    assert any("WordPress authentication cookies" in f.title for f in custom_result.findings)
    assert any(f.category == "information-disclosure" and f.extra.get("header") == "Server"
               for f in custom_result.findings)
    assert not any(f.category == "security-header" for f in hardening_result.findings)
    assert len(hardening_result.stats["matrix"]) == 11
    assert hardening_result.stats["matrix"]["WS-10"] == "PASS"


def test_http_sin_respuesta_no_se_informa_como_seis_headers_ausentes():
    """Un error de red no equivale a evidencia de headers ausentes."""
    response = HttpResult(False, None, {}, "", "https://example.test/", error="timeout")

    assert evaluate_security_headers(response, "https://example.test/") == []
