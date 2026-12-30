"""DNSDumpster-style enrichment tests (offline; no live DNS needed)."""

import json

from wpsentinel.storage.database import Database
from wpsentinel.core.surface import build_dnsdumpster, build_architecture
from wpsentinel.models import Finding, Evidence, Technology


def _mkdb(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    db.create_scan("scan-1", "https://example.com/", "example.com", "https",
                   "normal")
    db.update_scan("scan-1", engine_plan=[["subfinder"], ["nmap"], ["dnsrecon"]])
    import socket
    try:
        ip = socket.getaddrinfo("example.com", None, socket.AF_INET)[0][4][0]
    except OSError:
        ip = "93.184.216.34"
    db.save_target({
        "scan_id": "scan-1", "raw": "https://example.com/",
        "host": "example.com", "scheme": "https",
        "ip": ip, "is_wordpress": True, "authorized": True,
    })
    sub = Finding(
        id="f1", scan_id="scan-1", title="subfinder: subdomain mail.example.com",
        description="Subdomain discovered.", severity="info", confidence="medium",
        status="detected", category="recon",
        url="https://mail.example.com/",
        evidence=[Evidence(type="snippet", description="subfinder",
                           body_snippet="source: crt.sh")],
    )
    db.add_finding("scan-1", sub.to_dict())
    f2 = Finding(
        id="f2", scan_id="scan-1", title="Open port: 443/tcp (https)",
        description="Port open", severity="info", confidence="high",
        status="detected", category="open-port", url="example.com:443",
        evidence=[Evidence(type="snippet", description="nmap output",
                           body_snippet="443/tcp https nginx")],
    )
    db.add_finding("scan-1", f2.to_dict())
    db.add_technology("scan-1", Technology(
        name="WordPress", version="6.8", category="cms",
        confidence="high", source="httpx").to_dict())
    # fake DNS records via a real dnsrecon-style JSON in the work dir
    import os
    from wpsentinel.config import get_config
    work = get_config().work_dir / "scan-1"
    work.mkdir(parents=True, exist_ok=True)
    (work / "dnsrecon.json").write_text(json.dumps([
        {"type": "NS", "target": "ns1.example.com", "address": "1.1.1.1"},
        {"type": "MX", "exchange": "mx.example.com", "address": "2.2.2.2",
         "preference": 10},
        {"type": "TXT", "name": "example.com", "strings": "v=spf1 ?all"},
    ]))
    (work / "nmap.xml").write_text(
        f'<nmaprun><host><address addr="{ip}" addrtype="ipv4"/></host>'
        f'<host><ports><port protocol="tcp" portid="443"><service name="https" '
        f'product="nginx" version="1.18.0"/></port></ports></host></nmaprun>')
    return db


def test_build_architecture_still_works(tmp_path):
    db = _mkdb(tmp_path)
    d = build_architecture("scan-1", db)
    assert d["summary"]["subdomains"] == 1
    assert d["host"] == "example.com"


def test_build_dnsdumpster_shape(tmp_path):
    db = _mkdb(tmp_path)
    d = build_dnsdumpster("scan-1", db)
    assert d["host"] == "example.com"
    assert d["summary"]["subdomains"] == 1
    hosts = d["hosts"]
    assert any(h["host"] == "example.com" for h in hosts)
    assert any(h["host"] == "mail.example.com" for h in hosts)


def test_dnsdumpster_records_parsed(tmp_path):
    db = _mkdb(tmp_path)
    d = build_dnsdumpster("scan-1", db)
    assert [r["target"] for r in d["dns"]["ns"]] == ["ns1.example.com"]
    assert any(r["exchange"] == "mx.example.com" for r in d["dns"]["mx"])
    assert any("v=spf1" in r["text"] for r in d["dns"]["txt"])


def test_dnsdumpster_rollups(tmp_path):
    db = _mkdb(tmp_path)
    d = build_dnsdumpster("scan-1", db)
    assert isinstance(d["rollup"]["countries"], dict)
    assert isinstance(d["rollup"]["services"], dict)


def test_dnsdumpster_xlsx_export(tmp_path):
    import io
    db = _mkdb(tmp_path)
    d = build_dnsdumpster("scan-1", db)
    from wpsentinel.core.surface import _xlsx_dnsdumpster
    buf = io.BytesIO()
    _xlsx_dnsdumpster(d, buf)
    data = buf.getvalue()
    assert data[:4] == b"PK\x03\x04"  # valid xlsx (zip) signature
    assert len(data) > 500


def test_dnsdumpster_nmap_services_attach_to_scanned_ip(tmp_path):
    db = _mkdb(tmp_path)
    tgt_ip = db.get_target("scan-1")["ip"]
    d = build_dnsdumpster("scan-1", db)
    # the row whose IP is the scanned one should carry nmap services
    rows = [h for h in d["hosts"] if h["ip"] == tgt_ip]
    assert rows
    assert any(s["service"] == "https" for h in rows for s in h["services"])


def test_dnsdumpster_separates_ip_country_and_asn_country_and_sums_close(tmp_path, monkeypatch):
    from wpsentinel.core import surface
    db = Database(str(tmp_path / "asn-country.db"))
    db.create_scan("scan-asn", "https://example.test/", "example.test", "https",
                   "normal")
    db.save_target({
        "scan_id": "scan-asn", "raw": "https://example.test/", "host": "example.test",
        "authorized": True, "ip": "1.1.1.1", "base_url": "https://example.test",
    })
    monkeypatch.setattr(surface, "_resolve_a", lambda *a, **k: ["1.1.1.1"])
    monkeypatch.setattr(surface, "_asn_for", lambda ip: {
        "asn": "AS47583", "asn_name": "Hostinger Operations UAB", "country": "CL",
    })
    monkeypatch.setattr(surface, "_asn_registry_country", lambda asn: "LT")
    monkeypatch.setattr(surface, "_resolve_ptr", lambda ip, timeout=2.0: "")

    data = surface.build_dnsdumpster("scan-asn", db)
    row = next(r for r in data["hosts"] if r["ip"] == "1.1.1.1")
    assert row["country"] == "CL"             # IP geolocation (Países)
    assert row["asn_country"] == "LT"         # ASN registration (Hosting/ASN)
    rollup = data["rollup"]
    assert rollup["countries"].get("CL") == 1
    hostinger = next(v for k, v in rollup["networks"].items() if "Hostinger" in k or "47583" in k)
    assert hostinger["country"] == "LT"
    assert sum(rollup["countries"].values()) == data["summary"]["hosts"]
    assert sum(v["count"] for v in rollup["networks"].values()) == data["summary"]["hosts"]
