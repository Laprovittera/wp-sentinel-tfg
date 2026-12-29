"""Correlation engine tests (critical logic)."""

import tempfile
from pathlib import Path

import pytest

from wpsentinel.storage.database import Database
from wpsentinel.core.correlation import correlate
from wpsentinel.models import Evidence, Finding


def _make_db():
    tmp = tempfile.mkdtemp()
    return Database(Path(tmp) / "test.db")


def _finding(**kw):
    return Finding(**kw).to_dict()


def test_merges_same_cve_from_two_engines():
    db = _make_db()
    db.create_scan("scan1", "http://example.test", "example.test", "http", "normal")
    f1 = _finding(
        id="a1", scan_id="scan1", title="Contact Form 7 arbitrary upload",
        component="contact-form-7", severity="high", confidence="medium",
        status="suspected", category="known-vulnerabilities", cve=["CVE-2024-23643"],
        source_engines=["wpscan"],
        evidence=[Evidence(type="snippet", description="from wpscan").to_dict()])
    f2 = _finding(
        id="a2", scan_id="scan1", title="Contact Form 7 arbitrary upload",
        component="contact-form-7", severity="high", confidence="high",
        status="verified", category="known-vulnerabilities", cve=["CVE-2024-23643"],
        source_engines=["nuclei"],
        evidence=[Evidence(type="body", description="from nuclei").to_dict()])
    db.add_finding("scan1", f1)
    db.add_finding("scan1", f2)

    merged, removed = correlate("scan1", db)

    assert merged == 1
    assert removed == 1
    remaining = db.list_findings("scan1")
    assert len(remaining) == 1
    keep = remaining[0]
    assert keep["id"] == "a1"  # canonical = higher severity rank (same here), first
    sources = set(keep["source_engines"])
    assert "wpscan" in sources and "nuclei" in sources
    # one engine verified the issue -> promoted to verified + confirmed confidence
    assert keep["status"] == "verified"
    assert keep["confidence"] in ("high", "confirmed")
    assert keep["verified"] is True
    assert len(keep["evidence"]) == 2


def test_multiple_providers_merge_to_one_likely_finding():
    """WPScan + Patchstack + NVD agree on the same CVE -> ONE finding, LIKELY."""
    db = _make_db()
    db.create_scan("scan5", "http://example.test", "example.test", "http", "normal")
    for i, src in enumerate(["intel:wpscan_api", "intel:patchstack", "intel:nvd"]):
        db.add_finding("scan5", _finding(
            id=f"m{i}", scan_id="scan5", title="Plugin X arbitrary upload",
            component="plugin-x", severity="high", confidence="medium",
            status="suspected", category="known-vulnerabilities",
            cve=["CVE-2024-9999"], source_engines=[src]))
    merged, removed = correlate("scan5", db)
    assert merged == 1
    assert removed == 2
    remaining = db.list_findings("scan5")
    assert len(remaining) == 1
    keep = remaining[0]
    srcs = {s.replace("intel:", "") for s in keep["source_engines"]}
    assert {"wpscan_api", "patchstack", "nvd"} <= srcs
    # >=2 independent providers, no direct proof -> LIKELY + HIGH confidence
    assert keep["status"] == "likely"
    assert keep["confidence"] == "high"
    assert keep["verified"] is False
    assert keep["cve"] == ["CVE-2024-9999"]


def test_version_only_stays_suspected():
    db = _make_db()
    db.create_scan("scan2", "http://x.test", "x.test", "http", "normal")
    f = _finding(
        id="b1", scan_id="scan2", title="Plugin X vuln", component="plugin-x",
        severity="high", confidence="medium", status="suspected",
        category="known-vulnerabilities", cve=["CVE-2020-0001"],
        source_engines=["intel:nvd"], installed_version="1.0")
    db.add_finding("scan2", f)
    merged, removed = correlate("scan2", db)
    remaining = db.list_findings("scan2")
    assert remaining[0]["status"] == "suspected"
    assert remaining[0]["verified"] is False


def test_no_false_merge_of_different_issues():
    db = _make_db()
    db.create_scan("scan3", "http://x.test", "x.test", "http", "normal")
    db.add_finding("scan3", _finding(
        id="c1", scan_id="scan3", title="XML-RPC enabled", component="WordPress",
        severity="medium", status="verified", category="exposure",
        source_engines=["custom_wp"]))
    db.add_finding("scan3", _finding(
        id="c2", scan_id="scan3", title="REST user enumeration", component="WordPress",
        severity="high", status="verified", category="user-enumeration",
        source_engines=["custom_wp"]))
    merged, removed = correlate("scan3", db)
    assert merged == 0
    assert len(db.list_findings("scan3")) == 2


def test_merge_removes_duplicate_non_cve():
    db = _make_db()
    db.create_scan("scan4", "http://x.test", "x.test", "http", "normal")
    a = _finding(id="d1", scan_id="scan4", title="Missing security header X",
                 component=None, severity="low", status="verified",
                 category="security-header", source_engines=["custom_wp"])
    b = _finding(id="d2", scan_id="scan4", title="Missing security header X",
                 component=None, severity="low", status="verified",
                 category="security-header", source_engines=["nuclei"])
    db.add_finding("scan4", a)
    db.add_finding("scan4", b)
    merged, removed = correlate("scan4", db)
    assert removed == 1
    remaining = db.list_findings("scan4")
    assert len(remaining) == 1
    assert "nuclei" in remaining[0]["source_engines"]
