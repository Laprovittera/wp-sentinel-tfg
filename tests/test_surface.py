"""Attack-surface / architecture aggregation tests."""

import os

import pytest

from wpsentinel.core.surface import build_architecture
from wpsentinel.storage.database import Database


@pytest.fixture()
def db(tmp_path):
    return Database(os.path.join(str(tmp_path), "surface.db"))


def _seed(db, scan_id="abc123"):
    db.create_scan(scan_id, "https://example.com", "example.com", "https", "normal")
    db.save_target({
        "scan_id": scan_id, "raw": "https://example.com", "host": "example.com",
        "ip": "1.2.3.4", "reachable": True, "authorized": True,
    })
    db.add_finding(scan_id, {
        "id": "f1",
        "title": "subfinder: subdomain www.example.com",
        "category": "recon", "severity": "info", "confidence": "medium",
        "status": "detected", "url": "https://www.example.com/",
        "evidence": [{"type": "dns", "description": "subdomain record",
                      "body_snippet": "www.example.com (source: hackertarget, crt.sh)"}],
    })
    db.add_finding(scan_id, {
        "id": "f2",
        "title": "subfinder: subdomain api.example.com",
        "category": "recon", "severity": "info", "confidence": "medium",
        "status": "detected", "url": "https://api.example.com/", "evidence": [],
    })
    db.add_finding(scan_id, {
        "id": "f3",
        "title": "Open port: 443/tcp (https)", "category": "open-port",
        "severity": "low", "confidence": "high", "status": "detected",
        "url": "example.com:443",
    })
    db.add_finding(scan_id, {
        "id": "f4",
        "title": "Web Application Firewall detected: Cloudflare", "category": "waf",
        "severity": "info", "confidence": "medium", "status": "detected",
        "url": "https://example.com", "description": "Cloudflare in front.",
    })
    db.add_technology(scan_id, {
        "name": "nginx", "version": "1.18", "category": "server",
        "confidence": "confirmed", "source": "whatweb",
    })
    db.add_technology(scan_id, {
        "name": "cloudflare", "version": "", "category": "waf",
        "confidence": "confirmed", "source": "httpx",
    })


def test_architecture_subdomains(db):
    _seed(db)
    a = build_architecture("abc123", db)
    hosts = [s["host"] for s in a["subdomains"]]
    assert hosts == ["api.example.com", "www.example.com"]
    assert a["summary"]["subdomains"] == 2
    www = [s for s in a["subdomains"] if s["host"] == "www.example.com"][0]
    assert www["url"] == "https://www.example.com/"
    assert www["sources"] == ["hackertarget", "crt.sh"]


def test_architecture_tech_ports_waf(db):
    _seed(db)
    a = build_architecture("abc123", db)
    assert a["host"] == "example.com"
    assert a["ports"] == [{"port": 443, "proto": "tcp", "service": "https"}]
    assert a["summary"]["ports"] == 1
    assert a["waf"][0]["title"].startswith("Web Application Firewall detected")
    assert "server" in a["tech_groups"]
    assert a["tech_groups"]["server"][0]["name"] == "nginx"
    assert a["tech_groups"]["server"][0]["version"] == "1.18"
    assert a["summary"]["technologies"] == 2


def test_architecture_empty(db):
    db.create_scan("x1", "https://example.org", "example.org", "https", "quick")
    a = build_architecture("x1", db)
    assert a["subdomains"] == []
    assert a["ports"] == []
    assert a["waf"] == []
    assert a["tech_groups"] == {}
    assert a["summary"]["subdomains"] == 0
