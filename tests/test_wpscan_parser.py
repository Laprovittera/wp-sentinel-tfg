"""WPScan parser tests (offline, deterministic)."""

import json
import threading

from wpsentinel.engines.base import ScanContext
from wpsentinel.parsers.wpscan_parser import parse_wpscan_json
from wpsentinel.target import Target

SCAN_URL = "https://wp.example.com/"

VERSION_DICT = {
    "number": "4.13.9",
    "confidence": 80,
    "found_by": "Style (Passive Detection)",
}

DOC = {
    "version": {"number": "6.8.6", "confidence": 100},
    "main_theme": {
        "slug": "astra",
        "version": VERSION_DICT,
        "vulnerabilities": [{
            "title": "Theme XSS", "fixed_in": "4.13.10", "references": {},
        }],
    },
    "themes": {"astra": {"version": VERSION_DICT, "vulnerabilities": []}},
    "plugins": {
        "elementor": {
            "version": {"number": "4.2.2", "confidence": 50},
            "vulnerabilities": [{
                "title": "Elementor RCE", "fixed_in": "4.2.3",
                "references": {"cve": ["CVE-2026-0001"]},
            }],
        },
        "no-version-plugin": {"latest_version": {"number": "1.0.0"}},
    },
    "users": [{"id": 1, "username": "admin"}],
    "interesting_findings": [{
        "to_s": "XML-RPC seems to be enabled",
        "type": "xmlrpc", "url": SCAN_URL + "xmlrpc.php",
    }],
}


def test_parse_version_dicts_to_strings():
    r = parse_wpscan_json(json.dumps(DOC), SCAN_URL)
    versions = {t.name: t.version for t in r.technologies}
    assert versions["WordPress"] == "6.8.6"
    assert versions["astra"] == "4.13.9"
    assert versions["elementor"] == "4.2.2"
    assert versions["no-version-plugin"] == "1.0.0"
    assert any(t.name == "astra" for t in r.technologies)
    assert len(r.findings) >= 4  # core vulns + theme + plugin + xmlrpc/user


def test_cve_normalization_without_prefix():
    doc = dict(DOC)
    doc["plugins"] = {
        "elementor": {"version": "4.2.2", "vulnerabilities": [
            {"title": "E XSS", "fixed_in": "4.2.3",
             "references": {"cve": ["2023-5692"]}},
        ]},
    }
    r = parse_wpscan_json(json.dumps(doc), SCAN_URL)
    f = [x for x in r.findings if x.title == "E XSS"][0]
    assert f.cve == ["CVE-2023-5692"]


def test_persist_accepts_dict_versions(monkeypatch):
    """Regression: WPScan reports versions as dicts -> must not crash SQLite."""
    from wpsentinel.storage.database import Database
    from wpsentinel.engines.wpscan import WpscanEngine
    import uuid

    db = Database()
    t = Target(raw=SCAN_URL).normalize()
    t.fingerprint = {"is_wordpress": True}
    t.is_wordpress = True
    sid = "wpscan_parser_reg_" + uuid.uuid4().hex[:8]
    ctx = ScanContext(sid, t, "normal", {}, threading.Event(), db, {})
    r = parse_wpscan_json(json.dumps(DOC), SCAN_URL)
    WpscanEngine()._persist(ctx, r.findings, r.technologies, r.endpoints)
    assert len(db.list_findings(sid)) == len(r.findings)
    assert db.list_findings(sid)[0]["component"] is not None


def test_parse_aborted_scan_reports_failure_reason():
    doc = {
        "banner": {"version": "3.8.28"},
        "scan_aborted": "Update required, you can not run a scan if a database file is missing.",
        "target_url": SCAN_URL,
    }
    r = parse_wpscan_json(json.dumps(doc), SCAN_URL)
    assert r.findings == [] and r.technologies == []
    assert r.stats["aborted"] is True
    assert "Update required" in r.stats["scan_aborted"]
    assert r.extra["state"] == "failed"
    assert "Update required" in r.extra["error"]
    assert "WPScan aborted" in r.summary
