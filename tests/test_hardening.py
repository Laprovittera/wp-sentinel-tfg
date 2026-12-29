"""Hardening Audit engine tests (unit-level, no live network)."""

import threading

from wpsentinel.engines import hardening as eng
from wpsentinel.engines.base import ScanContext
from wpsentinel.engines.hardening import HardeningEngine
from wpsentinel.net import HttpResult
from wpsentinel.target import Target


def _ctx():
    t = Target(raw="https://example.com/").normalize()
    t.fingerprint = {"is_wordpress": True}
    t.is_wordpress = True
    return ScanContext(scan_id="t", target=t, profile="normal", scan_config={},
                       cancel_event=threading.Event(), db=None, engine_outputs={})


def _resp(status=200, body="", headers=None):
    return HttpResult(ok=status < 400, status_code=status, headers=headers or {},
                      body=body, final_url="https://example.com/")


def test_should_run_only_for_wordpress():
    t = Target(raw="https://example.com/").normalize()
    t.fingerprint = {"is_wordpress": False}
    t.is_wordpress = False
    ctx = ScanContext("t", t, "normal", {}, threading.Event(), None, {})
    ok, reason = HardeningEngine().should_run(ctx)
    assert ok is False
    assert "not WordPress" in reason


def test_should_run_autodetect_wp_when_fingerprint_unset(monkeypatch):
    # hardening may run in parallel with custom_wp, so the fingerprint flag is
    # not set yet -> it must self-detect WP markers on the root
    t = Target(raw="https://example.com/").normalize()
    t.fingerprint = {}
    t.is_wordpress = None
    ctx = ScanContext("t", t, "normal", {}, threading.Event(), None, {})
    monkeypatch.setattr(eng, "request",
                        lambda url, **k: _resp(200, '<link rel="stylesheet" '
                                                   'href="/wp-content/themes/x/style.css">'))
    ok, reason = HardeningEngine().should_run(ctx)
    assert ok is True
    assert t.is_wordpress is True
    assert t.fingerprint.get("is_wordpress") is True


def test_should_run_skips_when_no_wp_markers(monkeypatch):
    t = Target(raw="https://example.com/").normalize()
    t.fingerprint = {}
    t.is_wordpress = None
    ctx = ScanContext("t", t, "normal", {}, threading.Event(), None, {})
    monkeypatch.setattr(eng, "request",
                        lambda url, **k: _resp(404, "not found") if "wp-login" in url
                        else _resp(200, "plain site"))
    ok, reason = HardeningEngine().should_run(ctx)
    assert ok is False
    assert "not WordPress" in reason


def test_failing_checks_produce_findings(monkeypatch):
    # Cada control restante sigue ejecutándose; solo WS-07 se consolida en el evaluador.
    def fake_request(url, *a, **k):
        return _resp(200, "hello world")
    def fake_get(url, **k):
        return _resp(200, "hello world")
    monkeypatch.setattr(eng, "request", fake_request)
    monkeypatch.setattr(eng, "get", fake_get)

    r = HardeningEngine().run_checks(_ctx())
    assert len(r.stats["matrix"]) == 11
    assert "WS-07" not in r.stats["matrix"]
    assert set(r.stats["matrix"]) == {
        "WS-01", "WS-02", "WS-03", "WS-04", "WS-05", "WS-06",
        "WS-08", "WS-09", "WS-10", "WS-11", "WS-12",
    }
    assert not any(f.category == "security-header" for f in r.findings)
    assert r.stats["failed"] > 0
    ids = {f.title.split("]", 1)[0].lstrip("[") for f in r.findings if "[" in f.title}
    assert "WS-02" in ids  # sensitive files exposed
    assert "WS-06" in ids  # no brute force protection
    assert any("Hardening Audit" in f.title for f in r.findings)
    matrix_evidence = [f for f in r.findings if "Hardening Audit" in f.title][0]
    assert "PASS" in matrix_evidence.evidence[0].body_snippet


def test_fail_finding_titles_describe_detected_conditions(monkeypatch):
    methods = (
        "_wpconfig", "_sensitive_files", "_user_enum", "_xmlrpc", "_listing",
        "_login_protection", "_version_disclosure", "_rest_users", "_https",
        "_cron", "_securitytxt",
    )
    expected = {
        "WS-01": "[WS-01] wp-config.php content is exposed",
        "WS-02": "[WS-02] Sensitive configuration, debug, or backup files are exposed",
        "WS-03": "[WS-03] WordPress user enumeration is possible",
        "WS-04": "[WS-04] XML-RPC is enabled and accessible",
        "WS-05": "[WS-05] Directory listing is enabled",
        "WS-06": "[WS-06] Brute-force protection was not observed on wp-login.php",
        "WS-08": "[WS-08] WordPress version information is exposed",
        "WS-09": "[WS-09] REST API exposes users without authentication",
        "WS-10": "[WS-10] HTTPS is not enforced",
        "WS-11": "[WS-11] wp-cron.php is externally reachable",
        "WS-12": "[WS-12] No security contact is published at security.txt",
    }

    def fail(self, *_args, **_kwargs):
        return self._res("FAIL", "high", "simulated issue", detail="probe evidence")

    for method in methods:
        monkeypatch.setattr(HardeningEngine, method, fail)

    result = HardeningEngine().run_checks(_ctx())
    actual = {f.title.split("]", 1)[0][1:]: f.title for f in result.findings
                if f.title.startswith("[WS-")}

    assert actual == expected
    matrix = next(f for f in result.findings if "Hardening Audit" in f.title)
    assert "FAIL WS-03  User enumeration is disabled" in \
        matrix.evidence[0].body_snippet


def test_warn_finding_titles_say_control_could_not_be_verified(monkeypatch):
    methods = (
        "_wpconfig", "_sensitive_files", "_user_enum", "_xmlrpc", "_listing",
        "_login_protection", "_version_disclosure", "_rest_users", "_https",
        "_cron", "_securitytxt",
    )
    expected_subjects = {
        "WS-01": "whether wp-config.php content is exposed",
        "WS-02": "whether sensitive files are exposed",
        "WS-03": "whether WordPress user enumeration is possible",
        "WS-04": "whether XML-RPC is active",
        "WS-05": "whether directory listing is enabled",
        "WS-06": "whether brute-force protection is present on wp-login.php",
        "WS-08": "whether WordPress version information is exposed",
        "WS-09": "whether the REST API exposes users without authentication",
        "WS-10": "whether HTTPS is enforced",
        "WS-11": "whether wp-cron.php is externally reachable",
        "WS-12": "whether a security contact is published at security.txt",
    }

    def unverifiable(*_args, **_kwargs):
        raise OSError("network unavailable")

    for method in methods:
        monkeypatch.setattr(HardeningEngine, method, unverifiable)

    result = HardeningEngine().run_checks(_ctx())
    actual = {f.title.split("]", 1)[0][1:]: f.title for f in result.findings
                if f.title.startswith("[WS-")}
    expected = {
        check_id: f"[{check_id}] Could not verify {subject}"
        for check_id, subject in expected_subjects.items()
    }

    assert actual == expected


def test_ws10_keeps_https_check_without_duplicate_hsts_finding(monkeypatch):
    monkeypatch.setattr(eng, "get", lambda url, **_kwargs: _resp(200, headers={}))
    monkeypatch.setattr(eng, "request", lambda url, **_kwargs: _resp(200, headers={}))

    row = HardeningEngine()._https(_ctx(), "https://example.com")

    assert row["outcome"] == "PASS"
    assert "HSTS" not in row["name"]


def test_ws01_critical_wpconfig_exposure(monkeypatch):
    def fake_request(url, *a, **k):
        if url.endswith("/wp-config.php"):
            return _resp(200, "define('DB_PASSWORD', 'secret'); <?php")
        return _resp(200, "hello")
    monkeypatch.setattr(eng, "request", fake_request)
    monkeypatch.setattr(eng, "get", lambda url, **k: _resp(200, "hello"))

    r = HardeningEngine().run_checks(_ctx())
    crit = [f for f in r.findings if f.title.startswith("[WS-01]")]
    assert crit
    assert crit[0].severity.value == "critical"
    assert crit[0].category == "config-exposure"
    assert "DB_PASSWORD" in crit[0].evidence[0].body_snippet.upper()


def test_ws09_rest_user_enumeration_high(monkeypatch):
    def fake_get(url, **k):
        if url.endswith("/wp-json/wp/v2/users"):
            return _resp(200, '{"id":1,"name":"admin"}')
        return _resp(200, "hello")
    monkeypatch.setattr(eng, "request", lambda u, *a, **k: _resp(200, "hello"))
    monkeypatch.setattr(eng, "get", fake_get)

    r = HardeningEngine().run_checks(_ctx())
    f = [x for x in r.findings if x.title.startswith("[WS-09]")]
    assert f and f[0].severity.value == "high"
