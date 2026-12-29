"""Wapiti parser tests."""

from pathlib import Path

from wpsentinel.parsers.wapiti_parser import parse_wapiti_json

FIX = Path(__file__).parent / "fixtures"


def _load(name):
    return (FIX / name).read_text(encoding="utf-8")


def test_parses_real_vulnerabilities_with_cwe():
    r = parse_wapiti_json(_load("wapiti.json"))
    assert r.stats["crawled_pages"] == 3
    assert r.summary.startswith("wapiti crawled")
    by_cat = {f.category: f for f in r.findings}
    # SQLi (level 3) -> high severity, verified (curl payload matched)
    sqli = by_cat["sql-injection"]
    assert sqli.severity.value == "high"
    assert sqli.status.value == "verified"
    assert sqli.cwe == ["CWE-89"]
    assert sqli.parameter == "s"
    assert any("CWE-89" in c for c in sqli.cwe)
    # XSS (level 2) -> medium severity, verified
    xss = by_cat["xss"]
    assert xss.severity.value == "medium"
    assert xss.status.value == "verified"
    assert xss.cwe == ["CWE-79"]
    assert "alert(1)" in (xss.evidence[0].body_snippet or "")
    assert xss.cwe == ["CWE-79"]
    assert xss.references  # classification ref descriptions are attached


def test_additionals_map_to_detected():
    r = parse_wapiti_json(_load("wapiti.json"))
    methods = [f for f in r.findings if f.category == "http-methods"]
    assert len(methods) == 1
    assert methods[0].severity.value == "info"
    assert methods[0].status.value == "detected"
    assert methods[0].url == "/"
    assert "CONNECT" in (methods[0].evidence[0].body_snippet or "")


def test_sources_are_wapiti():
    r = parse_wapiti_json(_load("wapiti.json"))
    for f in r.findings:
        assert "wapiti" in f.source_engines


def test_bad_json_returns_empty():
    r = parse_wapiti_json("not json{{{")
    assert r.findings == []
    assert "no parseable" in r.summary


def test_ldap_injection_without_differential_proof_is_suspected_low():
    raw = '{"classifications": {}, "vulnerabilities": {"LDAP Injection": [' \
          '{"method": "GET", "path": "https://example.com/wp-json/oembed/1.0/embed", ' \
          '"parameter": "format", "info": "LDAP Injection via injection in the parameter format", ' \
          '"level": 4, "module": "ldap", "curl_command": "curl https://example.com/?format=*))"}]}}'
    r = parse_wapiti_json(raw)
    f = r.findings[0]
    assert f.category == "ldap-injection"
    assert f.status.value == "suspected"
    assert f.confidence.value == "low"
    assert f.verified is False


def test_sqli_and_xss_with_payload_proof_stay_verified():
    r = parse_wapiti_json(_load("wapiti.json"))
    by_cat = {f.category: f for f in r.findings}
    assert by_cat["sql-injection"].status.value == "verified"
    assert by_cat["xss"].status.value == "verified"
