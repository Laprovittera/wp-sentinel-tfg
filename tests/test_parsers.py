"""Parser tests using realistic fixtures."""

from pathlib import Path

import pytest

from wpsentinel.parsers.wpscan_parser import parse_wpscan_json
from wpsentinel.parsers.nuclei_parser import parse_nuclei_jsonl
from wpsentinel.parsers.nmap_parser import parse_nmap_xml
from wpsentinel.parsers.httpx_parser import parse_httpx_jsonl
from wpsentinel.parsers.katana_parser import parse_katana_jsonl
from wpsentinel.parsers.ffuf_parser import parse_ffuf_json
from wpsentinel.parsers.whatweb_parser import parse_whatweb_json
from wpsentinel.parsers.wafw00f_parser import parse_wafw00f_json
from wpsentinel.parsers.dalfox_parser import parse_dalfox_json
from wpsentinel.parsers.sqlmap_parser import parse_sqlmap_output

FIX = Path(__file__).parent / "fixtures"


def _load(name):
    return (FIX / name).read_text(encoding="utf-8")


class TestWpscan:
    def test_parses_plugins_and_cves(self):
        r = parse_wpscan_json(_load("wpscan.json"))
        plugins = [t for t in r.technologies if t.category == "plugin"]
        assert any(p.name == "contact-form-7" for p in plugins)
        vulns = [f for f in r.findings if f.category == "known-vulnerabilities"]
        assert len(vulns) >= 1
        cf7 = [f for f in vulns if f.component == "contact-form-7"][0]
        assert cf7.installed_version == "5.9.3"
        assert "CVE-2024-23643" in cf7.cve
        assert cf7.cvss == 9.8
        assert cf7.severity.value == "critical"
        assert cf7.status.value == "suspected"  # version-based -> not confirmed

    def test_user_enumeration_finding(self):
        r = parse_wpscan_json(_load("wpscan.json"))
        users = [f for f in r.findings if f.category == "user-enumeration"]
        assert any("admin" in f.title for f in users)

    def test_config_backup(self):
        r = parse_wpscan_json(_load("wpscan.json"))
        backups = [f for f in r.findings if f.category == "config-exposure"]
        assert any("wp-config.php.bak" in f.url for f in backups)
        assert all(f.severity.value == "critical" for f in backups)

    def test_core_version_vulnerabilities_parsed(self):
        doc = ('{"version":{"number":"6.4.2","status":"insecure",'
               '"vulnerabilities":[{"title":"WordPress < 6.4.3 - Deserialization",'
               '"references":{"url":["https://wordpress.org/news/"]}},'
               '{"title":"WordPress < 7.0.3 - Unauthenticated Blind SSRF",'
               '"references":{"wpvulndb":["xyz"]}}]}}')
        r = parse_wpscan_json(doc, "https://example.com/")
        vulns = [f for f in r.findings if f.component == "WordPress core"]
        assert len(vulns) == 2
        assert all(f.status.value == "suspected" for f in vulns)
        assert all(f.installed_version == "6.4.2" for f in vulns)
        # no CVSS present -> honest medium default, never "info"/"verified"
        assert all(f.severity.value == "medium" for f in vulns)

    def test_no_core_vulns_falls_back_to_aggregate(self):
        doc = ('{"version":{"number":"6.4.2","status":"secure"},'
               '"plugins":{"cf7":{"version":"5.9.3"}}}')
        r = parse_wpscan_json(doc, "https://example.com/")
        assert all(f.component != "WordPress core" for f in r.findings)


class TestNuclei:
    def test_parses_matches(self):
        r = parse_nuclei_jsonl(_load("nuclei.jsonl"))
        assert len(r.findings) == 3
        cve_f = [f for f in r.findings if f.cve == ["CVE-2024-23643"]]
        assert cve_f, "CVE finding expected"
        assert cve_f[0].status.value == "verified"  # has curl-command proof
        assert cve_f[0].confidence.value == "confirmed"
        assert cve_f[0].cwe == ["CWE-79"]


class TestNucleiNormalization:
    def test_normalizes_lowercase_cve(self):
        data = ('{"template-id":"cves/2026/CVE-2026-109618","info":{"name":"Test CVE",'
                '"severity":"critical","classification":{"cve-id":["cve-2026-109618"],'
                '"cwe-id":["cwe-416"]}},"matched-at":"https://example.test/",'
                '"matcher-status":true}')
        r = parse_nuclei_jsonl(data)
        assert len(r.findings) == 1
        f = r.findings[0]
        assert f.cve == ["CVE-2026-109618"]
        assert any("CVE-2026-109618" in ref for ref in f.references)


class TestNmap:
    def test_parses_open_ports(self):
        r = parse_nmap_xml(_load("nmap.xml"))
        ports = [f for f in r.findings if f.category == "open-port"]
        assert len(ports) == 2
        assert any("80" in p.url for p in ports)
        assert any(p.component == "nginx" for p in ports)
        assert any(e.url.startswith("http://") for e in r.endpoints)
        assert any(e.url.startswith("https://") for e in r.endpoints)


class TestHttpx:
    def test_parses_tech(self):
        r = parse_httpx_jsonl(_load("httpx.jsonl"))
        assert len(r.endpoints) == 2
        names = {t.name for t in r.technologies}
        assert {"WordPress", "PHP", "Elementor", "nginx"}.issubset(names)
        assert any(e.extra.get("cdn") == "Cloudflare" for e in r.endpoints)


class TestKatana:
    def test_parses_endpoints_with_params(self):
        r = parse_katana_jsonl(_load("katana.jsonl"))
        assert len(r.endpoints) == 3
        with_params = [e for e in r.endpoints if e.parameters]
        assert any("s" in e.parameters for e in with_params)
        assert any("per_page" in e.parameters for e in with_params)


class TestFfuf:
    def test_parses_discovered_urls(self):
        r = parse_ffuf_json(_load("ffuf.json"))
        urls = {e.url for e in r.endpoints}
        assert "http://example.test/wp-login.php" in urls
        assert "http://example.test/readme.html" in urls
        # 405 is not in the OK set -> excluded
        assert "http://example.test/xmlrpc.php" not in urls
        assert r.stats["results"] == 4
        assert r.stats["kept"] == 3


class TestWhatweb:
    def test_parses_plugins(self):
        r = parse_whatweb_json(_load("whatweb.json"))
        names = {t.name for t in r.technologies}
        assert "WordPress" in names
        wp = [t for t in r.technologies if t.name == "WordPress"][0]
        assert wp.version == "6.4.2"
        assert wp.confidence.value == "confirmed"
        el = [t for t in r.technologies if t.name == "Elementor"][0]
        assert el.confidence.value == "medium"


class TestWafw00f:
    def test_parses_waf(self):
        r = parse_wafw00f_json(_load("wafw00f.json"))
        assert len(r.findings) == 1
        assert r.findings[0].component == "Cloudflare"
        assert r.findings[0].category == "waf"
        assert any(t.category == "waf" for t in r.technologies)


class TestDalfox:
    def test_parses_xss(self):
        r = parse_dalfox_json(_load("dalfox.json"))
        assert len(r.findings) == 1
        f = r.findings[0]
        assert f.parameter == "q"
        assert f.severity.value == "high"
        assert f.status.value == "verified"
        assert f.cwe == ["CWE-79"]


class TestSqlmap:
    def test_parses_console_output(self):
        out = """[INFO] testing connection to the target URL
[INFO] testing if the target URL is stable
[INFO] GET parameter 'id' appears to be dynamic
[INFO] testing for SQL injection on GET parameter 'id'
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 1=1--
    Type: UNION query
    Title: Generic UNION query (NULL) - 3 columns
    Payload: id=1 UNION ALL SELECT NULL,NULL,NULL--
[INFO] the back-end DBMS is MySQL
"""
        r = parse_sqlmap_output(out)
        assert len(r.findings) == 1
        f = r.findings[0]
        assert f.parameter == "id"
        assert f.category == "sql-injection"
        assert f.status.value == "verified"
        assert f.severity.value == "high"
        assert r.stats.get("dbms") == "MySQL"
