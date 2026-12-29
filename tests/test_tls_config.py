"""Pruebas offline y smoke tests opt-in para el motor TLS nativo."""

from __future__ import annotations

import os
import threading
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from wpsentinel.core.priority import compute_priority
from wpsentinel.engines.base import ScanContext
from wpsentinel.engines.registry import engine_classes
from wpsentinel.engines.tls_config import (
    CERT_EXPIRY_WARNING_DAYS,
    CertificateProbeResult,
    LocalTLSCapabilityError,
    TLSProbeResult,
    TlsConfigEngine,
    _certificate_findings,
    _certificate_facts,
    _protocol_finding,
)
from wpsentinel.target import Target

NOW = datetime(2026, 10, 5, 12, tzinfo=timezone.utc)


def _certificate(hostname, *, not_before=None, not_after=None, self_signed=False):
    not_before = not_before or NOW - timedelta(days=10)
    not_after = not_after or NOW + timedelta(days=365)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    issuer = subject if self_signed else x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "T5 fixture root")
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before.replace(tzinfo=None))
        .not_valid_after(not_after.replace(tzinfo=None))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False
        )
        .add_extension(
            x509.BasicConstraints(ca=self_signed, path_length=None), critical=True
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.DER)


def _ctx():
    target = Target(raw="https://example.test").normalize()
    target.authorized = True
    return ScanContext(
        scan_id="tls-config-test",
        target=target,
        profile="normal",
        scan_config={"authorized": True},
        cancel_event=threading.Event(),
        db=None,
        engine_outputs={},
    )


def _findings_for_certificate(der, *, host="example.test", chain_valid=True):
    return _certificate_findings(
        CertificateProbeResult(der, chain_valid=chain_valid),
        host,
        443,
        f"https://{host}/",
        now=NOW,
    )


def test_certificate_fixture_valido_no_genera_finding():
    der = _certificate("example.test")

    findings, facts = _findings_for_certificate(der)

    assert facts["chain_valid"] is True
    assert facts["hostname_matches"] is True
    assert facts["expired"] is False
    assert facts["days_until_expiry"] > CERT_EXPIRY_WARNING_DAYS
    assert findings == []


def test_certificate_fixture_expirado_es_critical():
    der = _certificate(
        "example.test",
        not_before=NOW - timedelta(days=400),
        not_after=NOW - timedelta(days=1),
    )

    findings, facts = _findings_for_certificate(der)

    expired, = [finding for finding in findings
                if finding.extra.get("certificate_state") == "expired"]
    assert facts["expired"] is True
    assert expired.severity.value == "critical"
    assert expired.cve == []


def test_certificate_fixture_autofirmado_produce_chain_critical():
    der = _certificate("example.test", self_signed=True)

    findings, facts = _findings_for_certificate(der, chain_valid=False)

    chain, = [finding for finding in findings
              if finding.extra.get("certificate_state") == "chain_invalid"]
    assert facts["hostname_matches"] is True
    assert chain.severity.value == "critical"


def test_certificate_fixture_hostname_mismatch_es_critical():
    der = _certificate("other.example.test")

    findings, facts = _findings_for_certificate(der, host="example.test")

    mismatch, = [finding for finding in findings
                 if finding.extra.get("certificate_state") == "hostname_mismatch"]
    assert facts["hostname_matches"] is False
    assert mismatch.severity.value == "critical"


def test_certificate_fixture_con_vencimiento_proximo_es_warning():
    der = _certificate(
        "example.test", not_after=NOW + timedelta(days=CERT_EXPIRY_WARNING_DAYS - 1)
    )

    findings, facts = _findings_for_certificate(der)

    warning, = [finding for finding in findings
                if finding.extra.get("certificate_state") == "warning"]
    assert facts["expired"] is False
    assert warning.severity.value == "low"
    assert warning.extra["certificate_state"] == "warning"


def test_protocolo_legacy_soportado_tiene_severidad_y_prioridad_sin_cve(monkeypatch):
    engine = TlsConfigEngine()
    cert = _certificate("example.test")
    engine._probe_protocol = lambda _host, _port, label, _enum: TLSProbeResult(
        "supported", "TLSv1" if label == "TLS 1.0" else label.replace(" ", ""),
        "ECDHE-RSA-AES128-GCM-SHA256",
    )
    engine._probe_certificate = lambda _host, _port: CertificateProbeResult(
        cert, chain_valid=True
    )
    engine._probe_weak_cipher = lambda *_args: TLSProbeResult("not_supported")

    result = engine.run_checks(_ctx(), now=NOW)
    legacy = {finding.extra["tls_protocol"]: finding
              for finding in result.findings if finding.extra.get("tls_protocol")}

    assert legacy["TLS 1.0"].severity.value == "high"
    assert legacy["TLS 1.1"].severity.value == "medium"
    assert legacy["TLS 1.0"].cve == []
    assert compute_priority(legacy["TLS 1.0"].to_dict()) == (700, "HIGH")
    assert result.stats["protocols"]["TLS 1.2"]["state"] == "supported"
    assert result.stats["protocols"]["TLS 1.3"]["state"] == "supported"
    assert result.stats["mozilla_tls_profile_reference"] == "old"


def test_cifrado_debil_detectado_usa_severidad_y_prioridad_sin_cve(monkeypatch):
    engine = TlsConfigEngine()
    cert = _certificate("example.test")
    engine._probe_protocol = lambda *_args: TLSProbeResult("supported", "TLSv1_3", "TLS_AES_128_GCM_SHA256")
    engine._probe_certificate = lambda *_args: CertificateProbeResult(cert, chain_valid=True)

    def weak_probe(_host, _port, label, _cipher_expression):
        if label == "RC4":
            return TLSProbeResult("supported", "TLSv1_2", "RC4-SHA")
        return TLSProbeResult("not_supported")

    engine._probe_weak_cipher = weak_probe
    result = engine.run_checks(_ctx(), now=NOW)
    weak, = [finding for finding in result.findings
             if finding.extra.get("cipher_group") == "RC4"]

    assert weak.severity.value == "critical"
    assert weak.category == "tls"
    assert weak.cve == []
    assert compute_priority(weak.to_dict()) == (850, "CRITICAL")


def test_openssl_local_limit_es_no_verificable_informativo_no_inferencia(monkeypatch):
    def local_openssl_cannot_configure(_enum_name):
        raise LocalTLSCapabilityError("local OpenSSL cannot configure legacy protocol")

    monkeypatch.setattr(
        "wpsentinel.engines.tls_config._protocol_context",
        local_openssl_cannot_configure,
    )
    probe = TlsConfigEngine()._probe_protocol("example.test", 443, "TLS 1.0", "TLSv1")
    finding = _protocol_finding("TLS 1.0", probe, "https://example.test/", "high")

    assert probe.state == "not_verifiable"
    assert probe.local_capability is True
    assert probe.state not in {"supported", "not_supported"}
    assert "local OpenSSL" in probe.reason
    assert finding.severity.value == "info"
    assert finding.extra["protocol_state"] == "not_verifiable"
    assert finding.extra["local_openssl_limit"] is True


def test_motor_tls_es_nativo_y_no_depende_de_comandos_externos():
    engine = TlsConfigEngine()
    registered = engine_classes()
    removed_names = ("ssl" + "yze", "test" + "ssl")

    assert engine.command is None
    assert engine.requirements == []
    assert engine.build_command(_ctx()) is None
    assert all(name not in registered for name in removed_names)


@pytest.mark.parametrize(
    ("hostname", "port", "expectation"),
    [
        ("badssl.com", 443, "valid"),
        ("expired.badssl.com", 443, "expired"),
        ("self-signed.badssl.com", 443, "chain_invalid"),
        ("wrong.host.badssl.com", 443, "hostname_mismatch"),
    ],
)
@pytest.mark.skipif(
    os.environ.get("WPS_RUN_BADSSL_TESTS") != "1",
    reason="Set WPS_RUN_BADSSL_TESTS=1 to run public badssl.com TLS fixtures",
)
def test_badssl_certificados_reales(hostname, port, expectation):
    """Smoke test optional against public BadSSL cert-validation endpoints."""
    probe = TlsConfigEngine()._probe_certificate(hostname, port)
    if probe.certificate_der is None and probe.connection_error:
        pytest.skip(f"BadSSL endpoint unreachable: {probe.connection_error}")
    findings, facts = _certificate_findings(
        probe, hostname, port, f"https://{hostname}:{port}/", now=NOW
    )
    states = {finding.extra.get("certificate_state") for finding in findings}

    if expectation == "valid":
        assert probe.chain_valid is True
        assert facts["hostname_matches"] is True
        assert facts["expired"] is False
    elif expectation == "expired":
        assert facts["expired"] is True
        assert "expired" in states
    elif expectation == "chain_invalid":
        assert probe.chain_valid is False
        assert "chain_invalid" in states
    elif expectation == "hostname_mismatch":
        assert facts["hostname_matches"] is False
        assert "hostname_mismatch" in states


@pytest.mark.parametrize(
    ("hostname", "port", "enum_name", "label"),
    [
        ("tls-v1-0.badssl.com", 1010, "TLSv1", "TLS 1.0"),
        ("tls-v1-1.badssl.com", 1011, "TLSv1_1", "TLS 1.1"),
    ],
)
@pytest.mark.skipif(
    os.environ.get("WPS_RUN_BADSSL_TESTS") != "1",
    reason="Set WPS_RUN_BADSSL_TESTS=1 to run public badssl.com TLS fixtures",
)
def test_badssl_protocolos_legacy_no_infiere_cuando_no_es_verificable(
    hostname, port, enum_name, label
):
    probe = TlsConfigEngine()._probe_protocol(hostname, port, label, enum_name)
    if probe.state == "not_verifiable" and not probe.local_capability:
        pytest.skip(f"BadSSL protocol endpoint unavailable: {probe.reason}")
    assert probe.state in {"supported", "not_verifiable"}
    if probe.state == "not_verifiable":
        assert probe.local_capability is True
