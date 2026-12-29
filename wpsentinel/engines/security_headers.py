"""Pure evaluation of HTTP security headers from an existing response."""

from __future__ import annotations

import re
from typing import Callable

from ..models import Confidence, Evidence, Finding
from ..net import HttpResult

HSTS_MIN_MAX_AGE = 31_536_000
OWASP_SECURE_HEADERS_REFERENCE = "https://owasp.org/www-project-secure-headers/"

_HEADER_SEVERITY = {
    "Strict-Transport-Security": "high",
    "Content-Security-Policy": "high",
    "X-Frame-Options": "medium",
    "X-Content-Type-Options": "low",
    "Referrer-Policy": "low",
    "Permissions-Policy": "low",
}

_HEADER_REMEDIATION = {
    "Strict-Transport-Security": (
        "Send Strict-Transport-Security with max-age of at least 31536000 seconds over HTTPS."
    ),
    "Content-Security-Policy": (
        "Define a restrictive Content-Security-Policy and avoid unsafe-inline and unsafe-eval."
    ),
    "X-Frame-Options": "Set X-Frame-Options to DENY or SAMEORIGIN.",
    "X-Content-Type-Options": "Set X-Content-Type-Options to nosniff.",
    "Referrer-Policy": (
        "Set a privacy-preserving Referrer-Policy, such as strict-origin-when-cross-origin."
    ),
    "Permissions-Policy": "Set a valid, restrictive Permissions-Policy.",
}

_REFERRER_POLICIES = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
}
_HEADER_VALIDATORS: dict[str, Callable[[str], str | None]]


def _hsts_error(value: str) -> str | None:
    directives: dict[str, str | None] = {}
    for part in value.split(";"):
        directive = part.strip()
        if not directive:
            continue
        name, separator, argument = directive.partition("=")
        name = name.strip().casefold()
        argument = argument.strip() if separator else None
        if name in directives:
            return f"duplicate {name} directive"
        if name not in {"max-age", "includesubdomains", "preload"}:
            return f"unsupported {name or 'empty'} directive"
        if name in {"includesubdomains", "preload"} and argument is not None:
            return f"{name} must not have a value"
        directives[name] = argument

    max_age = directives.get("max-age")
    if max_age is None:
        return "max-age is missing or invalid"
    if not re.fullmatch(r"[0-9]+", max_age):
        return "max-age is not a non-negative integer"
    if int(max_age) < HSTS_MIN_MAX_AGE:
        return f"max-age is below {HSTS_MIN_MAX_AGE} seconds"
    return None


def _csp_error(value: str) -> str | None:
    directives = [part.strip() for part in value.split(";") if part.strip()]
    if not directives:
        return "policy is empty"
    seen: set[str] = set()
    for directive in directives:
        tokens = directive.split()
        name = tokens[0].casefold()
        if not re.fullmatch(r"[a-z][a-z0-9-]*", name):
            return "directive name is invalid"
        if name in seen:
            return f"duplicate {name} directive"
        seen.add(name)
        if any(token.casefold() in {"'unsafe-inline'", "'unsafe-eval'"} for token in tokens[1:]):
            return f"{name} allows unsafe-inline or unsafe-eval"
    return None


def _x_frame_options_error(value: str) -> str | None:
    if value.strip().casefold() not in {"deny", "sameorigin"}:
        return "value must be DENY or SAMEORIGIN"
    return None


def _nosniff_error(value: str) -> str | None:
    if value.strip().casefold() != "nosniff":
        return "value must be nosniff"
    return None


def _referrer_policy_error(value: str) -> str | None:
    policies = [part.strip().casefold() for part in value.split(",") if part.strip()]
    if not policies or any(policy not in _REFERRER_POLICIES for policy in policies):
        return "value is not a recognized Referrer-Policy"
    if policies[-1] == "unsafe-url":
        return "unsafe-url exposes the full referrer"
    return None


_PERMISSIONS_DIRECTIVE = re.compile(r"^([a-z][a-z0-9-]*)\s*=\s*\(([^()]*)\)$", re.I)
_QUOTED_ORIGIN = re.compile(r'^"https?://[^"\s]+"$', re.I)


def _permissions_policy_error(value: str) -> str | None:
    directives = [part.strip() for part in value.split(",") if part.strip()]
    if not directives:
        return "policy is empty"
    seen: set[str] = set()
    for directive in directives:
        match = _PERMISSIONS_DIRECTIVE.fullmatch(directive)
        if not match:
            return "directive syntax is invalid"
        name = match.group(1).casefold()
        if name in seen:
            return f"duplicate {name} directive"
        seen.add(name)
        for token in match.group(2).split():
            if token == "*":
                return f"{name} allows every origin"
            if token.casefold() not in {"self", "src"} and not _QUOTED_ORIGIN.fullmatch(token):
                return f"{name} contains an invalid allowlist entry"
    return None


_HEADER_VALIDATORS = {
    "Strict-Transport-Security": _hsts_error,
    "Content-Security-Policy": _csp_error,
    "X-Frame-Options": _x_frame_options_error,
    "X-Content-Type-Options": _nosniff_error,
    "Referrer-Policy": _referrer_policy_error,
    "Permissions-Policy": _permissions_policy_error,
}


def evaluate_security_headers(response: HttpResult, url: str) -> list[Finding]:
    """Return one finding per security header, without issuing network requests.

    A missing HTTP response is not evidence that the server omitted headers, so
    it returns no findings. A real HTTP response always yields six findings,
    including informational findings for correctly configured headers.
    """
    if response.status_code is None:
        return []

    headers = {str(name).casefold(): str(value) for name, value in (response.headers or {}).items()}
    findings = []
    for name, severity in _HEADER_SEVERITY.items():
        value = headers.get(name.casefold())
        if value is None:
            state = "absent"
            detail = "header is absent"
            finding_severity = severity
            remediation = _HEADER_REMEDIATION[name]
        else:
            validation_error = _HEADER_VALIDATORS[name](value)
            if validation_error:
                state = "malconfigured"
                detail = validation_error
                finding_severity = severity
                remediation = _HEADER_REMEDIATION[name]
            else:
                state = "present"
                detail = "header meets the configured baseline"
                finding_severity = "info"
                remediation = "No remediation required; maintain this header policy."

        evidence_headers = {name: value} if value is not None else {}
        findings.append(Finding(
            title=f"Security header {name}: {state}",
            description=f"{name} is {state}: {detail}.",
            severity=finding_severity,
            confidence=Confidence.CONFIRMED,
            category="security-header",
            url=url,
            remediation=remediation,
            references=[OWASP_SECURE_HEADERS_REFERENCE],
            evidence=[Evidence(
                type="header",
                description=f"HTTP {name} evaluation",
                request=f"GET {url}",
                response=f"HTTP {response.status_code}",
                status_code=response.status_code,
                headers=evidence_headers,
            )],
            extra={"header": name, "header_state": state},
        ))

    server = headers.get("server")
    if server and any(token in server.casefold() for token in ("apache", "nginx", "iis", "litespeed")):
        findings.append(Finding(
            title=f"Web server version disclosure (Server: {server})",
            description=(
                "The Server header discloses web-server software, which can help "
                "attackers select targeted exploits."
            ),
            severity="info",
            confidence=Confidence.CONFIRMED,
            category="information-disclosure",
            url=url,
            remediation="Remove or minimize product and version details in the Server header.",
            evidence=[Evidence(
                type="header",
                description="Server header",
                request=f"GET {url}",
                response=f"HTTP {response.status_code}",
                status_code=response.status_code,
                headers={"Server": server},
            )],
            extra={"header": "Server", "header_state": "disclosure"},
        ))
    return findings
