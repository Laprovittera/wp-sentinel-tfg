"""Native TLS configuration audit using only stdlib ssl and cryptography."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import time
import warnings
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.x509.oid import NameOID

from ..events import emit
from ..models import Confidence, EngineResult, EngineState, Evidence, Finding
from .base import BaseEngine, ParsedResult, ScanContext

TLS_PROBE_TIMEOUT_SECONDS = 3.0
CERT_EXPIRY_WARNING_DAYS = 30
MOZILLA_TLS_CONFIG_REFERENCE = "https://ssl-config.mozilla.org/"

_PROTOCOLS = (
    ("TLS 1.0", "TLSv1", "high"),
    ("TLS 1.1", "TLSv1_1", "medium"),
    ("TLS 1.2", "TLSv1_2", None),
    ("TLS 1.3", "TLSv1_3", None),
)

# Keep active cipher enumeration bounded. Each entry is offered alone so a
# successful handshake is evidence that the server accepts that weak family.
_WEAK_CIPHER_PROBES = (
    ("NULL / anonymous", "eNULL:aNULL", "critical"),
    ("RC4", "RC4", "critical"),
    ("EXPORT", "EXPORT", "critical"),
    ("3DES", "DES-CBC3-SHA", "high"),
    ("CBC with SHA-1", "AES128-SHA:AES256-SHA", "medium"),
)

_HOSTNAME_MISMATCH_VERIFY_CODE = 62
_CERT_NOT_YET_VALID_VERIFY_CODE = 9
_CERT_EXPIRED_VERIFY_CODE = 10


class LocalTLSCapabilityError(RuntimeError):
    """The local OpenSSL build cannot construct the requested probe context."""


@dataclass(frozen=True)
class TLSProbeResult:
    state: str
    negotiated_protocol: str | None = None
    cipher: str | None = None
    reason: str | None = None
    local_capability: bool = False


@dataclass(frozen=True)
class CertificateProbeResult:
    certificate_der: bytes | None
    chain_valid: bool | None
    verification_error: str | None = None
    verify_code: int | None = None
    connection_error: str | None = None


class TlsConfigEngine(BaseEngine):
    """Probe TLS negotiation, certificate validation and weak cipher support."""

    name = "tls_config"
    display_name = "Native TLS Configuration Audit"
    version = "1.0.0"
    description = "Native TLS protocol, certificate and cipher configuration checks"
    capabilities = ["tls"]
    command = None
    requirements = []
    default_timeout = 45
    supported_profiles = ["normal", "deep", "custom"]
    install_hint = "Built in using Python ssl and cryptography"

    def should_run(self, ctx: ScanContext) -> tuple[bool, str]:
        ok, reason = super().should_run(ctx)
        if not ok:
            return ok, reason
        if ctx.target.scheme != "https":
            return False, "target is not HTTPS"
        return True, ""

    def run(self, ctx: ScanContext) -> EngineResult:
        result = EngineResult(engine=self.name, scan_id=ctx.scan_id, version=self.version)
        ok, reason = self.should_run(ctx)
        if not ok:
            result.state = EngineState.SKIPPED
            result.summary = reason
            result.finished_at = time.time()
            ctx.db.upsert_engine_result(ctx.scan_id, result)
            emit("engine.skipped", scan_id=ctx.scan_id, engine=self.name, reason=reason)
            return result

        started = time.time()
        result.state = EngineState.RUNNING
        result.started_at = started
        ctx.db.upsert_engine_result(ctx.scan_id, result)
        ctx.log("Starting native TLS configuration audit", engine=self.name)
        emit("engine.started", scan_id=ctx.scan_id, engine=self.name, version=self.version)
        try:
            parsed = self.run_checks(ctx)
            result.findings = len(parsed.findings)
            result.summary = parsed.summary
            result.stats = parsed.stats
            result.state = EngineState.COMPLETED if not ctx.is_cancelled() else EngineState.CANCELLED
            self._persist(ctx, parsed.findings, parsed.technologies, parsed.endpoints)
        except Exception as exc:
            result.state = EngineState.FAILED
            result.error = f"{type(exc).__name__}: {str(exc)[:200]}"
            result.summary = "native TLS audit failed safely"
            ctx.log(result.error, level="error", engine=self.name)
        result.finished_at = time.time()
        result.duration = result.finished_at - started
        ctx.db.upsert_engine_result(ctx.scan_id, result)
        emit("engine.finished", scan_id=ctx.scan_id, engine=self.name,
             state=result.state.value, findings=result.findings, duration=result.duration)
        return result

    def run_checks(self, ctx: ScanContext, *, now: datetime | None = None) -> ParsedResult:
        host = ctx.target.host
        port = ctx.target.port or 443
        url = ctx.target.base_url
        current = now or datetime.now(timezone.utc)
        findings: list[Finding] = []
        protocols: dict[str, dict[str, Any]] = {}
        weak_ciphers: list[dict[str, Any]] = []

        for label, enum_name, severity in _PROTOCOLS:
            if ctx.is_cancelled():
                break
            probe = self._probe_protocol(host, port, label, enum_name)
            protocols[label] = _probe_as_dict(probe)
            if probe.state == "supported" and severity:
                findings.append(_finding(
                    title=f"Insecure protocol {label} enabled on {host}:{port}",
                    description=(
                        f"The TLS endpoint accepts {label}. Disable this deprecated "
                        "protocol and require TLS 1.2 or newer."
                    ),
                    severity=severity,
                    url=url,
                    component="TLS",
                    remediation="Disable TLS 1.0/1.1 and retain TLS 1.2/1.3.",
                    evidence=f"Negotiated {probe.negotiated_protocol}; cipher {probe.cipher}.",
                    extra={"tls_protocol": label, "protocol_state": probe.state,
                           "negotiated_cipher": probe.cipher},
                ))
            elif probe.state == "not_verifiable" and probe.local_capability:
                findings.append(_finding(
                    title=f"{label} could not be verified with local OpenSSL",
                    description=(
                        f"The local OpenSSL build could not construct a {label} probe. "
                        "This is unknown, not evidence that the server supports or rejects it."
                    ),
                    severity="info",
                    url=url,
                    component="TLS",
                    remediation="Repeat the check with a local TLS library that can offer this protocol.",
                    evidence=probe.reason or "local TLS capability unavailable",
                    extra={"tls_protocol": label, "protocol_state": "not_verifiable",
                           "local_openssl_limit": True},
                ))

        if not ctx.is_cancelled():
            certificate_probe = self._probe_certificate(host, port)
            certificate_findings, certificate_stats = _certificate_findings(
                certificate_probe, host, port, url, now=current
            )
            findings.extend(certificate_findings)
        else:
            certificate_stats = {"state": "cancelled"}

        if not ctx.is_cancelled():
            for label, ciphers, severity in _WEAK_CIPHER_PROBES:
                probe = self._probe_weak_cipher(host, port, label, ciphers)
                weak_ciphers.append({"group": label, **_probe_as_dict(probe)})
                if probe.state == "supported":
                    findings.append(_finding(
                        title=f"Weak TLS cipher {label} accepted on {host}:{port}",
                        description=(
                            f"The TLS endpoint negotiated a cipher in the weak {label} family: "
                            f"{probe.cipher or 'unknown cipher'}."
                        ),
                        severity=severity,
                        url=url,
                        component="TLS",
                        remediation="Remove weak cipher suites and prefer AEAD with forward secrecy.",
                        evidence=f"TLS {probe.negotiated_protocol}; cipher {probe.cipher}.",
                        extra={"cipher_group": label, "cipher_state": probe.state,
                               "cipher": probe.cipher},
                    ))
                elif probe.state == "not_verifiable" and probe.local_capability:
                    findings.append(_finding(
                        title=f"Weak cipher family {label} could not be tested locally",
                        description=(
                            "The local OpenSSL build cannot offer this cipher family; "
                            "the server's support is unknown."
                        ),
                        severity="info",
                        url=url,
                        component="TLS",
                        remediation="Repeat with a TLS library that supports this cipher probe.",
                        evidence=probe.reason or "local cipher capability unavailable",
                        extra={"cipher_group": label, "cipher_state": "not_verifiable",
                               "local_openssl_limit": True},
                    ))
        else:
            weak_ciphers = [{"group": label, "state": "cancelled"}
                            for label, _ciphers, _severity in _WEAK_CIPHER_PROBES]

        profile = _mozilla_profile(protocols, certificate_stats, weak_ciphers)
        stats = {
            "protocols": protocols,
            "certificate": certificate_stats,
            "weak_ciphers": weak_ciphers,
            "mozilla_tls_profile_reference": profile,
            "probe_timeout_seconds": TLS_PROBE_TIMEOUT_SECONDS,
        }
        summary = (
            f"native TLS audit: {len(findings)} finding(s), "
            f"Mozilla profile reference {profile}"
        )
        return ParsedResult(findings=findings, summary=summary, stats=stats)

    def _probe_protocol(
        self, host: str, port: int, label: str, enum_name: str,
    ) -> TLSProbeResult:
        try:
            context = _protocol_context(enum_name)
        except LocalTLSCapabilityError as exc:
            return TLSProbeResult("not_verifiable", reason=str(exc), local_capability=True)
        try:
            handshake = _connect_tls(host, port, context, TLS_PROBE_TIMEOUT_SECONDS)
            return TLSProbeResult(
                "supported", handshake["protocol"], handshake["cipher"]
            )
        except ssl.SSLError as exc:
            reason = _ssl_error_text(exc)
            if _explicit_protocol_rejection(exc):
                return TLSProbeResult("not_supported", reason=reason)
            if _local_protocol_failure(exc):
                return TLSProbeResult("not_verifiable", reason=reason, local_capability=True)
            return TLSProbeResult("not_verifiable", reason=reason)
        except (OSError, TimeoutError) as exc:
            return TLSProbeResult("not_verifiable", reason=f"{type(exc).__name__}: {exc}")

    def _probe_certificate(self, host: str, port: int) -> CertificateProbeResult:
        try:
            context = ssl.create_default_context()
            handshake = _connect_tls(host, port, context, TLS_PROBE_TIMEOUT_SECONDS)
            return CertificateProbeResult(
                handshake["certificate_der"], chain_valid=True
            )
        except ssl.SSLCertVerificationError as exc:
            code = getattr(exc, "verify_code", None)
            error = _ssl_error_text(exc)
            chain_valid = _chain_validity_from_verify_error(code, error)
            try:
                context = _certificate_fallback_context()
                handshake = _connect_tls(host, port, context, TLS_PROBE_TIMEOUT_SECONDS)
                return CertificateProbeResult(
                    handshake["certificate_der"], chain_valid, error, code
                )
            except (LocalTLSCapabilityError, ssl.SSLError, OSError, TimeoutError) as fallback_error:
                return CertificateProbeResult(
                    None, chain_valid, error, code,
                    f"could not retrieve the presented certificate: {_ssl_error_text(fallback_error)}",
                )
        except (LocalTLSCapabilityError, ssl.SSLError) as exc:
            error = _ssl_error_text(exc)
            try:
                # A TLS 1.0-only endpoint can reject the verified client's
                # default minimum; fetch its leaf with a separate unverified
                # context so certificate facts are still reported accurately.
                context = _certificate_fallback_context()
                handshake = _connect_tls(host, port, context, TLS_PROBE_TIMEOUT_SECONDS)
                return CertificateProbeResult(
                    handshake["certificate_der"], None, connection_error=error
                )
            except (LocalTLSCapabilityError, ssl.SSLError, OSError, TimeoutError) as fallback_error:
                return CertificateProbeResult(
                    None, None, connection_error=(
                        f"{error}; fallback: {_ssl_error_text(fallback_error)}"
                    )
                )
        except (OSError, TimeoutError) as exc:
            return CertificateProbeResult(
                None, None, connection_error=_ssl_error_text(exc)
            )

    def _probe_weak_cipher(
        self, host: str, port: int, label: str, cipher_expression: str,
    ) -> TLSProbeResult:
        try:
            context = _cipher_context(cipher_expression)
        except LocalTLSCapabilityError as exc:
            return TLSProbeResult("not_verifiable", reason=str(exc), local_capability=True)
        try:
            handshake = _connect_tls(host, port, context, TLS_PROBE_TIMEOUT_SECONDS)
            return TLSProbeResult(
                "supported", handshake["protocol"], handshake["cipher"]
            )
        except ssl.SSLError as exc:
            reason = _ssl_error_text(exc)
            if getattr(exc, "reason", "") == "NO_SHARED_CIPHER":
                return TLSProbeResult("not_supported", reason=reason)
            if _local_protocol_failure(exc):
                return TLSProbeResult("not_verifiable", reason=reason, local_capability=True)
            return TLSProbeResult("not_verifiable", reason=reason)
        except (OSError, TimeoutError) as exc:
            return TLSProbeResult("not_verifiable", reason=f"{type(exc).__name__}: {exc}")


def _protocol_context(enum_name: str) -> ssl.SSLContext:
    try:
        with warnings.catch_warnings():
            # Python/OpenSSL may deprecate legacy version constants locally.
            warnings.simplefilter("ignore", DeprecationWarning)
            version = getattr(ssl.TLSVersion, enum_name)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.minimum_version = version
            context.maximum_version = version
            if enum_name in {"TLSv1", "TLSv1_1"}:
                context.set_ciphers("DEFAULT:@SECLEVEL=0")
            return context
    except (AttributeError, ValueError, ssl.SSLError) as exc:
        raise LocalTLSCapabilityError(
            f"local OpenSSL cannot configure protocol {enum_name}: {exc}"
        ) from exc


def _certificate_fallback_context() -> ssl.SSLContext:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.minimum_version = ssl.TLSVersion.TLSv1
            context.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED
            context.set_ciphers("DEFAULT:@SECLEVEL=0")
            return context
    except (AttributeError, ValueError, ssl.SSLError) as exc:
        raise LocalTLSCapabilityError(
            f"local OpenSSL cannot retrieve a certificate from a legacy endpoint: {exc}"
        ) from exc


def _cipher_context(cipher_expression: str) -> ssl.SSLContext:
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers(f"{cipher_expression}:@SECLEVEL=0")
        return context
    except (ValueError, ssl.SSLError) as exc:
        raise LocalTLSCapabilityError(
            f"local OpenSSL cannot offer cipher probe {cipher_expression}: {exc}"
        ) from exc


def _connect_tls(host: str, port: int, context: ssl.SSLContext, timeout: float) -> dict[str, Any]:
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        tls_socket = context.wrap_socket(raw, server_hostname=host)
    except Exception:
        raw.close()
        raise
    try:
        cipher = tls_socket.cipher()
        return {
            "protocol": tls_socket.version(),
            "cipher": cipher[0] if cipher else None,
            "certificate_der": tls_socket.getpeercert(binary_form=True),
        }
    finally:
        tls_socket.close()


def _ssl_error_text(error: BaseException) -> str:
    message = getattr(error, "verify_message", None) or str(error)
    return f"{type(error).__name__}: {message[:240]}"


def _explicit_protocol_rejection(error: ssl.SSLError) -> bool:
    reason = str(getattr(error, "reason", "")).upper()
    return reason in {"TLSV1_ALERT_PROTOCOL_VERSION", "SSLV3_ALERT_PROTOCOL_VERSION"}


def _local_protocol_failure(error: ssl.SSLError) -> bool:
    reason = str(getattr(error, "reason", "")).upper()
    return reason in {"NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE"}


def _chain_validity_from_verify_error(code: int | None, message: str) -> bool:
    # These OpenSSL verify failures describe leaf identity/date, not an untrusted path.
    if code in {_HOSTNAME_MISMATCH_VERIFY_CODE, _CERT_NOT_YET_VALID_VERIFY_CODE,
                _CERT_EXPIRED_VERIFY_CODE}:
        return True
    lower = message.casefold()
    if "hostname mismatch" in lower or "certificate has expired" in lower:
        return True
    return False


def _certificate_facts(
    certificate_der: bytes,
    hostname: str,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    certificate = x509.load_der_x509_certificate(certificate_der)
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    not_before = certificate.not_valid_before_utc
    not_after = certificate.not_valid_after_utc
    try:
        signature_hash = certificate.signature_hash_algorithm.name
    except (UnsupportedAlgorithm, AttributeError):
        signature_hash = "unknown"
    public_key = certificate.public_key()
    return {
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "not_yet_valid": current < not_before,
        "expired": current >= not_after,
        "days_until_expiry": round((not_after - current).total_seconds() / 86400, 2),
        "hostname_matches": _certificate_matches_host(certificate, hostname),
        "signature_hash": signature_hash,
        "public_key_type": type(public_key).__name__,
        "public_key_bits": getattr(public_key, "key_size", None),
    }


def _certificate_matches_host(certificate: x509.Certificate, hostname: str) -> bool:
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        try:
            normalized_host = hostname.encode("idna").decode("ascii").casefold().rstrip(".")
        except UnicodeError:
            return False
        try:
            san = certificate.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value
            dns_names = san.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            dns_names = []
        if dns_names:
            return any(_dns_name_matches(pattern, normalized_host) for pattern in dns_names)
        common_names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return any(
            _dns_name_matches(attribute.value, normalized_host)
            for attribute in common_names
        )

    try:
        san = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    except x509.ExtensionNotFound:
        return False
    return ip in san.get_values_for_type(x509.IPAddress)


def _dns_name_matches(pattern: str, hostname: str) -> bool:
    pattern = pattern.casefold().rstrip(".")
    try:
        if not pattern.startswith("*."):
            pattern = pattern.encode("idna").decode("ascii")
        suffix = pattern[2:] if pattern.startswith("*.") else ""
        if pattern.startswith("*."):
            suffix = suffix.encode("idna").decode("ascii")
            return (
                hostname.endswith("." + suffix)
                and bool(hostname[: -(len(suffix) + 1)])
                and "." not in hostname[: -(len(suffix) + 1)]
            )
        return pattern == hostname
    except UnicodeError:
        return False


def _certificate_findings(
    probe: CertificateProbeResult,
    host: str,
    port: int,
    url: str,
    *,
    now: datetime | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    stats: dict[str, Any] = {
        "chain_valid": probe.chain_valid,
        "verify_code": probe.verify_code,
        "verification_error": probe.verification_error,
        "connection_error": probe.connection_error,
    }
    if probe.certificate_der is None:
        if probe.chain_valid is False:
            findings.append(_finding(
                title=f"TLS certificate chain invalid on {host}:{port}",
                description="The server certificate could not be validated against the local trust store.",
                severity="critical", url=url, component="TLS",
                remediation="Install a valid certificate and serve the complete trusted certificate chain.",
                evidence=probe.verification_error or "certificate path validation failed",
                extra={"certificate_state": "chain_invalid", "chain_valid": False},
            ))
        else:
            findings.append(_finding(
                title=f"TLS certificate could not be verified on {host}:{port}",
                description=(probe.connection_error or probe.verification_error
                             or "No leaf certificate was available from the TLS handshake."),
                severity="info", url=url, component="TLS",
                remediation="Repeat the certificate check when the TLS endpoint is reachable.",
                evidence="Certificate metadata unavailable.",
                extra={"certificate_state": "not_verifiable"},
            ))
        return findings, stats

    try:
        facts = _certificate_facts(probe.certificate_der, host, now=now)
    except (ValueError, UnsupportedAlgorithm) as exc:
        stats["parse_error"] = f"{type(exc).__name__}: {str(exc)[:180]}"
        findings.append(_finding(
            title=f"TLS certificate could not be parsed on {host}:{port}",
            description="A certificate was presented, but its X.509 fields could not be parsed.",
            severity="info", url=url, component="TLS",
            remediation="Inspect the certificate chain and server TLS configuration.",
            evidence=stats["parse_error"],
            extra={"certificate_state": "not_verifiable"},
        ))
        return findings, stats
    stats.update(facts)
    certificate_issues: list[str] = []

    if probe.chain_valid is False:
        certificate_issues.append("chain_invalid")
        findings.append(_finding(
            title=f"TLS certificate chain invalid on {host}:{port}",
            description=(probe.verification_error or
                         "The server certificate chain is not trusted by the local trust store."),
            severity="critical", url=url, component="TLS",
            remediation="Install a valid certificate and serve the complete trusted certificate chain.",
            evidence=f"Issuer: {facts['issuer']}; subject: {facts['subject']}.",
            extra={"certificate_state": "chain_invalid", "chain_valid": False,
                   "not_after": facts["not_after"]},
        ))
    elif probe.chain_valid is None:
        certificate_issues.append("chain_not_verifiable")
        findings.append(_finding(
            title=f"TLS certificate chain could not be verified on {host}:{port}",
            description=probe.connection_error or "The trust chain result is unknown.",
            severity="info", url=url, component="TLS",
            remediation="Repeat the check with a complete and reachable certificate chain.",
            evidence=f"Issuer: {facts['issuer']}; subject: {facts['subject']}.",
            extra={"certificate_state": "not_verifiable", "chain_valid": None},
        ))

    if not facts["hostname_matches"]:
        certificate_issues.append("hostname_mismatch")
        findings.append(_finding(
            title=f"TLS certificate hostname mismatch on {host}:{port}",
            description=f"The presented certificate subject {facts['subject']} does not match {host}.",
            severity="critical", url=url, component="TLS",
            remediation="Serve a certificate whose SAN covers the requested hostname.",
            evidence=f"Subject: {facts['subject']}; issuer: {facts['issuer']}.",
            extra={"certificate_state": "hostname_mismatch", "hostname_matches": False},
        ))

    if facts["not_yet_valid"]:
        certificate_issues.append("not_yet_valid")
        findings.append(_finding(
            title=f"TLS certificate is not yet valid on {host}:{port}",
            description=f"The certificate validity window begins at {facts['not_before']}.",
            severity="critical", url=url, component="TLS",
            remediation="Install a certificate whose validity window has started.",
            evidence=f"Not before: {facts['not_before']}.",
            extra={"certificate_state": "not_yet_valid", "not_before": facts["not_before"]},
        ))
    elif facts["expired"]:
        certificate_issues.append("expired")
        findings.append(_finding(
            title=f"TLS certificate expired on {host}:{port}",
            description=f"The certificate expired at {facts['not_after']}.",
            severity="critical", url=url, component="TLS",
            remediation="Renew and deploy the TLS certificate.",
            evidence=f"Not after: {facts['not_after']}.",
            extra={"certificate_state": "expired", "not_after": facts["not_after"]},
        ))
    elif facts["days_until_expiry"] <= CERT_EXPIRY_WARNING_DAYS:
        certificate_issues.append("expiring_soon")
        findings.append(_finding(
            title=f"TLS certificate expires soon on {host}:{port}",
            description=(f"The certificate expires in {facts['days_until_expiry']:.1f} days "
                         f"({facts['not_after']})."),
            severity="low",
            url=url,
            component="TLS",
            remediation="Renew the certificate before it expires.",
            evidence=f"Not after: {facts['not_after']}.",
            extra={"certificate_state": "warning", "not_after": facts["not_after"],
                   "days_until_expiry": facts["days_until_expiry"]},
        ))
    stats["issues"] = certificate_issues
    if any(issue in certificate_issues for issue in (
        "chain_invalid", "hostname_mismatch", "not_yet_valid", "expired",
    )):
        stats["state"] = "invalid"
    elif "chain_not_verifiable" in certificate_issues:
        stats["state"] = "not_verifiable"
    elif "expiring_soon" in certificate_issues:
        stats["state"] = "expiring_soon"
    else:
        stats["state"] = "valid"
    return findings, stats


def _protocol_finding(label: str, probe: TLSProbeResult, url: str,
                      severity: str | None) -> Finding | None:
    if probe.state == "supported" and severity:
        return _finding(
            title=f"Insecure protocol {label} enabled",
            description=(f"The TLS endpoint accepts {label}; Mozilla TLS configuration "
                         "guidance recommends disabling deprecated protocol versions."),
            severity=severity,
            url=url,
            component="TLS",
            remediation="Disable TLS 1.0/1.1 and retain TLS 1.2/1.3.",
            evidence=f"Negotiated {probe.negotiated_protocol}; cipher {probe.cipher}.",
            extra={"tls_protocol": label, "protocol_state": "supported",
                   "negotiated_cipher": probe.cipher},
        )
    if probe.state == "not_verifiable" and probe.local_capability:
        return _finding(
            title=f"{label} could not be verified with local OpenSSL",
            description=(
                f"The local OpenSSL build could not construct a {label} probe. "
                "This is unknown, not evidence that the server supports or rejects it."
            ),
            severity="info",
            url=url,
            component="TLS",
            remediation="Repeat the check with a local TLS library that can offer this protocol.",
            evidence=probe.reason or "local TLS capability unavailable",
            extra={"tls_protocol": label, "protocol_state": "not_verifiable",
                   "local_openssl_limit": True},
        )
    return None


def _weak_cipher_finding(
    host: str,
    port: int,
    url: str,
    label: str,
    probe: TLSProbeResult,
    severity: str,
) -> Finding | None:
    if probe.state == "supported":
        return _finding(
            title=f"Weak TLS cipher {label} accepted",
            description=(f"The endpoint negotiated a cipher in the weak {label} family: "
                         f"{probe.cipher or 'unknown cipher'}."),
            severity=severity,
            url=url,
            component="TLS",
            remediation="Remove weak cipher suites and prefer AEAD with forward secrecy.",
            evidence=f"TLS {probe.negotiated_protocol}; cipher {probe.cipher}.",
            extra={"cipher_group": label, "cipher_state": "supported",
                   "cipher": probe.cipher},
        )
    if probe.state == "not_verifiable" and probe.local_capability:
        return _finding(
            title=f"Weak cipher family {label} could not be tested locally",
            description=(
                "The local OpenSSL build cannot offer this cipher family; "
                "the server's support is unknown."
            ),
            severity="info",
            url=url,
            component="TLS",
            remediation="Repeat with a TLS library that supports this cipher probe.",
            evidence=probe.reason or "local cipher capability unavailable",
            extra={"cipher_group": label, "cipher_state": "not_verifiable",
                   "local_openssl_limit": True},
        )
    return None


def _finding(*, title: str, description: str, severity: str, url: str,
             component: str, remediation: str, evidence: str,
             extra: dict[str, Any]) -> Finding:
    return Finding(
        title=title,
        description=description,
        severity=severity,
        confidence=Confidence.CONFIRMED,
        status="detected",
        category="tls",
        component=component,
        url=url,
        remediation=remediation,
        references=[MOZILLA_TLS_CONFIG_REFERENCE],
        evidence=[Evidence(type="tls", description="native TLS handshake check",
                           body_snippet=evidence[:500])],
        extra=extra,
    )


def _probe_as_dict(probe: TLSProbeResult) -> dict[str, Any]:
    return {
        "state": probe.state,
        "negotiated_protocol": probe.negotiated_protocol,
        "cipher": probe.cipher,
        "reason": probe.reason,
        "local_capability": probe.local_capability,
    }


def _mozilla_profile(protocols: dict[str, dict[str, Any]], certificate: dict[str, Any],
                     weak_ciphers: list[dict[str, Any]]) -> str:
    if (certificate.get("expired") or certificate.get("not_yet_valid")
            or certificate.get("chain_valid") is False
            or certificate.get("hostname_matches") is False):
        return "old"
    if any(protocols.get(label, {}).get("state") == "supported"
           for label in ("TLS 1.0", "TLS 1.1")):
        return "old"
    if any(probe.get("state") == "supported" for probe in weak_ciphers):
        return "old"
    if certificate.get("chain_valid") is not True or certificate.get("hostname_matches") is not True:
        return "not_verifiable"
    if any(protocols.get(label, {}).get("state") == "not_verifiable"
           for label in ("TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3")):
        return "not_verifiable"
    if protocols.get("TLS 1.3", {}).get("state") == "supported":
        return "modern"
    if protocols.get("TLS 1.2", {}).get("state") == "supported":
        return "intermediate"
    return "old"
