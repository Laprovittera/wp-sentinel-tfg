"""Parser tests for the newly integrated engines (nikto, wfuzz, dnsrecon,
sstimap, subfinder). The tools themselves are optional at runtime; the
parsers must be correct regardless.
"""

import threading

from wpsentinel.engines.base import ScanContext
from wpsentinel.engines.nikto import NiktoEngine
from wpsentinel.engines.wfuzz import WfuzzEngine
from wpsentinel.engines.dnsrecon import DnsreconEngine
from wpsentinel.engines.sstimap import SstimapEngine
from wpsentinel.engines.subfinder import SubfinderEngine
from wpsentinel.engines.httpx import HttpxEngine
from wpsentinel.engines.wapiti import _CAPABILITIES as WAPITI_CAPABILITIES, _MODULES as WAPITI_MODULES
from wpsentinel.target import Target


def _ctx():
    t = Target(raw="https://example.com/").normalize()
    t.fingerprint = {"is_wordpress": True}
    return ScanContext(scan_id="t", target=t, profile="normal", scan_config={},
                       cancel_event=threading.Event(), db=None, engine_outputs={})


def test_nikto_parses_findings():
    out = (
        "- Nikto v2.5.0\n"
        "+ Target IP:          1.2.3.4\n"
        "+ Server: nginx/1.18\n"
        "+ /wp-config.php.bak: Backup file found.\n"
        "+ /admin/: Directory indexing found.\n"
        "+ OSVDB-3092: /cgi-bin/: This might be interesting...\n"
    )
    r = NiktoEngine().parse(out, "", _ctx())
    cats = sorted(f.category for f in r.findings)
    assert len(r.findings) == 3
    assert "config_backup" in cats  # .bak -> medium
    assert any(f.severity.value == "medium" for f in r.findings)
    assert any(f.severity.value == "low" for f in r.findings)  # directory indexing
    assert any(f.references for f in r.findings)  # OSVDB reference attached


def test_nikto_classifies_informational_and_low_lines():
    out = "\n".join([
        "+ No CGI Directories found (use '-C all' to force check all possible dirs)",
        "+ 1 host(s) tested",
        "+ Scan terminated: 20 errors and 13 items reported on the remote host",
        "+ Multiple IPs found: 1.2.3.4, 5.6.7.8",
        "+ Platform:           Linux/Unix",
        "+ SSL Info:           Subject: /CN=example.com",
        "+ Uncommon header(s) 'panel' found, with contents: hpanel",
        "+ Server may leak inodes via ETags, header found with file /favicon.ico",
        "+ Retrieved x-powered-by header: PHP/8.1.34",
        "+ Access-Control-Allow-Origin: *",
        "+ Retrieved access-control-allow-origin header: *.",
    ])
    r = NiktoEngine().parse(out, "", _ctx())
    by_text = {f.description: f.severity.value for f in r.findings}
    assert by_text["No CGI Directories found (use '-C all' to force check all possible dirs)"] == "info"
    assert by_text["1 host(s) tested"] == "info"
    assert by_text["Scan terminated: 20 errors and 13 items reported on the remote host"] == "info"
    assert by_text["Multiple IPs found: 1.2.3.4, 5.6.7.8"] == "info"
    assert by_text["Platform:           Linux/Unix"] == "info"
    assert by_text["SSL Info:           Subject: /CN=example.com"] == "info"
    assert by_text["Uncommon header(s) 'panel' found, with contents: hpanel"] == "info"
    assert by_text["Server may leak inodes via ETags, header found with file /favicon.ico"] == "low"
    assert by_text["Retrieved x-powered-by header: PHP/8.1.34"] == "low"
    assert by_text["Access-Control-Allow-Origin: *"] == "low"
    assert by_text["Retrieved access-control-allow-origin header: *."] == "low"
    assert not any(f.severity.value == "high" for f in r.findings)

def test_wfuzz_parses_hits_into_endpoints():
    out = (
        '{"fuzzurl":"https://example.com/FUZZ","result":['
        '{"payload":"https://example.com/robots.txt","code":200},'
        '{"payload":"https://example.com/secret","code":302},'
        '{"payload":"https://example.com/nope","code":404}'
        ']}'
    )
    r = WfuzzEngine().parse(out, "", _ctx())
    assert len(r.endpoints) == 2  # 404 filtered
    assert len(r.findings) == 2
    assert all(f.category == "content-discovery" for f in r.findings)
    assert any(e.url.endswith("/robots.txt") for e in r.endpoints)


def test_wfuzz_parses_flat_list_output():
    out = (
        '[{"payload":"https://example.com/wp-login.php","code":200},'
        '{"payload":"https://example.com/wp-content","code":200},'
        '{"payload":"https://example.com/nope","code":404}]'
    )
    r = WfuzzEngine().parse(out, "", _ctx())
    assert len(r.endpoints) == 2  # 404 filtered
    assert len(r.findings) == 2
    assert any(e.url.endswith("/wp-login.php") for e in r.endpoints)


def test_dnsrecon_parses_records():
    out = ('[{"type":"A","name":"example.com","address":"1.2.3.4"},'
           '{"type":"NS","name":"example.com","target":"ns1.example.com"},'
           '{"type":"SOA","name":"example.com","mname":"ns1.example.com"}]')
    r = DnsreconEngine().parse(out, "", _ctx())
    assert len(r.findings) == 2  # NS + SOA, A is informational-only
    assert any(f.title.startswith("dnsrecon: NS") for f in r.findings)
    assert any(f.category == "recon" for f in r.findings)


def test_wapiti_conserva_modulos_dast_y_omite_tls():
    # Solo se desactiva el módulo TLS; el resto del DAST sigue intacto.
    assert "ssl" not in WAPITI_MODULES["normal"].split(",")
    assert "ssl" not in WAPITI_MODULES["deep"].split(",")
    assert "xss" in WAPITI_MODULES["normal"]
    assert "sql" in WAPITI_MODULES["normal"]
    assert "upload" in WAPITI_MODULES["deep"]
    assert "ssrf" in WAPITI_MODULES["deep"]
    assert "tls" not in WAPITI_CAPABILITIES


def test_sstimap_parses_confirmation():
    out = (
        "[i] Checking for template injection\n"
        "[+] Parameter 'name' is vulnerable\n"
        "[+] Engine: Jinja2\n"
        "[+] Payload: {{7*7}}\n"
    )
    r = SstimapEngine().parse(out, "", _ctx())
    assert len(r.findings) == 1
    assert r.findings[0].severity.value == "critical"
    assert r.findings[0].category == "ssti"
    assert "Jinja2" in r.findings[0].description
    assert r.stats["vulnerable"] is True


def test_wpprobe_removed_from_registry():
    from wpsentinel.engines.registry import get_engine
    try:
        get_engine("wpprobe")
    except KeyError:
        pass
    else:
        raise AssertionError("wpprobe engine should have been removed")


def test_wpscan_only_clean_or_vulnerable_exit_codes_are_success():
    from wpsentinel.engines.wpscan import WpscanEngine
    # CMSScanner/WPScan: 0 = OK, 5 = vulnerable; 1/2/3/4 = CLI/interrupt/
    # exception/error (scan did not finish) and must be failed.
    for code in (0, 5):
        assert code in WpscanEngine.success_exit_codes
    for code in (1, 2, 3, 4):
        assert code not in WpscanEngine.success_exit_codes


def test_subfinder_parses_jsonl():
    out = (
        '{"host":"api.example.com","input":"example.com","source":"crtsh"}\n'
        '{"host":"blog.example.com","input":"example.com","source":"alienvault"}\n'
        '{"host":"nope.example.org","input":"example.com","source":"crtsh"}\n'
        '{"host":"example.com","input":"example.com","source":"crtsh"}\n'
    )
    engine = SubfinderEngine()
    r = engine.parse(out, "", _ctx())
    assert len(r.findings) == 2  # apex domain filtered, unrelated domain filtered
    assert all(f.category == "recon" for f in r.findings)
    assert r.stats["subdomains"] == 2
    assert any("api.example.com" in f.title for f in r.findings)
    assert any("crtsh" in f.description for f in r.findings)
    api = next(f for f in r.findings if f.title.endswith("api.example.com"))
    assert engine.parsed_findings[0] is r.findings[0]
    assert api.title == "subfinder: subdomain api.example.com"
    assert api.category == "recon"
    assert api.description == (
        "Discovered subdomain api.example.com for example.com via passive sources "
        "(crtsh). Enumerate services, TLS certificates and application content on it."
    )
    assert api.url == "https://api.example.com/"
    assert api.evidence[0].type == "dns"
    assert api.evidence[0].description == "subdomain record"
    assert api.evidence[0].body_snippet == "api.example.com (source: crtsh)"


def test_httpx_uses_projectdiscovery_binary_not_python(monkeypatch):
    monkeypatch.setattr(HttpxEngine, "binary_paths", [])
    monkeypatch.setattr(
        "wpsentinel.engines.base.shutil.which",
        lambda name: "/usr/bin/httpx-toolkit" if name == "httpx-toolkit"
        else "/usr/bin/httpx" if name == "httpx" else None,
    )
    assert HttpxEngine().find_binary() == "/usr/bin/httpx-toolkit"


def test_httpx_build_command_uses_list_file_for_httpx_toolkit(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from wpsentinel.engines import httpx as httpx_mod
    class _Cfg:
        work_dir = tmp_path
        http_timeout = 20
    monkeypatch.setattr(httpx_mod, "get_config", lambda: _Cfg())
    ctx = _ctx()
    args = HttpxEngine().build_command(ctx)
    assert "-u" not in args
    assert "-l" in args
    target_file = args[args.index("-l") + 1]
    assert open(target_file, encoding="utf-8").read().strip() == ctx.target.base_url
    assert args[0] == "httpx-toolkit"
