"""Version applicability and missing-CVSS regressions."""

import json
import sqlite3
import threading
from types import SimpleNamespace

import pytest

from wpsentinel.core import intel as intel_mod
from wpsentinel.core.intelligence.sources import NVDProvider, Vuln
from wpsentinel.core.versioning import (
    is_real_component,
    parse_version,
    version_is_affected,
)
from wpsentinel.engines.base import ScanContext
from wpsentinel.models import Confidence, Finding, FindingStatus, Technology
from wpsentinel.parsers.wpscan_parser import parse_wpscan_json
from wpsentinel.storage.database import Database
from wpsentinel.target import Target


@pytest.mark.parametrize("installed,fixed,affected,title,expected", [
    ("4.4.5", None, "< 2.7.7", None, False),
    ("4.4.5", None, "3.6.0-3.6.2", None, False),
    ("4.4.5", None, "< 4.4.1", None, False),
    ("4.4.5", "4.4.1", None, None, False),
    ("4.4.5", "4.4.6", None, None, True),
    ("4.4.5", None, None, "Elementor < 4.4.1 - XSS", False),
    ("4.4.5", None, None, "Elementor 3.6.0 - 3.6.2 - Upload", False),
    ("4.4.5-rc1", None, "< 4.4.6", None, True),
    ("4.14.6", None, "< 3.5.2", None, False),
    ("4.14.6", None, None,
     "The Astra theme ... all versions up to, and including, 4.6.8", False),
    (None, None, "< 4.4.1", None, None),
])
def test_version_applicability_examples(installed, fixed, affected, title, expected):
    assert version_is_affected(installed, fixed, affected, title or "") is expected


def test_version_parser_tolerates_suffixes_and_invalid_component_names():
    assert parse_version("v4.4.5") == parse_version("4.4.5")
    assert parse_version("4.4.5-pro") == parse_version("4.4.5")
    assert parse_version("4.4.5 RC1") is not None
    assert parse_version("4.4.5 RC1") <= parse_version("4.4.5")
    assert parse_version("not-a-version") is None
    assert not is_real_component("*")
    assert not is_real_component(None)
    assert is_real_component("elementor")
    assert is_real_component("astra")


def _wpscan_doc(plugin_version, vulnerabilities):
    plugin = {"vulnerabilities": vulnerabilities}
    if plugin_version is not None:
        plugin["version"] = plugin_version
    return json.dumps({"plugins": {"elementor": plugin}})


def test_wpscan_parser_filters_not_applicable_elementor_ranges():
    doc = _wpscan_doc("4.4.5", [
        {"title": "Elementor Page Builder < 2.7.7 - Authenticated Stored XSS",
         "fixed_in": "2.7.7", "references": {"cve": ["2020-0001"]}},
        {"title": "Elementor 3.6.0-3.6.2 - Subscriber+ Arbitrary File Upload",
         "fixed_in": "3.6.3", "references": {"cve": ["2022-1329"]}},
        {"title": "Elementor < 4.4.1 - Contributor+ Stored XSS",
         "fixed_in": "4.4.1", "references": {"cve": ["2026-0001"]}},
    ])
    result = parse_wpscan_json(doc, "https://example.test/")
    assert [f for f in result.findings if f.category == "known-vulnerabilities"] == []
    # The detected plugin technology itself is still retained.
    assert any(t.name == "elementor" and t.version == "4.4.5" for t in result.technologies)


def test_wpscan_parser_keeps_affected_and_unknown_installed_version():
    doc_affected = _wpscan_doc("4.4.0", [{
        "title": "Elementor < 4.4.1 - Stored XSS", "fixed_in": "4.4.1",
        "references": {"cve": ["2026-0001"]},
        "cvss": {"base_score": 0},
    }])
    result = parse_wpscan_json(doc_affected, "https://example.test/")
    vulns = [f for f in result.findings if f.category == "known-vulnerabilities"]
    assert len(vulns) == 1
    f = vulns[0]
    assert f.installed_version == "4.4.0"
    assert f.fixed_version == "4.4.1"
    assert f.cvss is None  # missing CVSS is never stored as 0.0
    assert f.status == FindingStatus.SUSPECTED

    doc_unknown = _wpscan_doc(None, [{
        "title": "Elementor < 4.4.1 - Stored XSS", "fixed_in": "4.4.1",
    }])
    result = parse_wpscan_json(doc_unknown, "https://example.test/")
    vulns = [f for f in result.findings if f.category == "known-vulnerabilities"]
    assert len(vulns) == 1
    assert vulns[0].status == FindingStatus.SUSPECTED
    assert vulns[0].confidence == Confidence.LOW
    assert "Installed version is unknown" in vulns[0].description


def test_wpscan_parser_ignores_wildcard_component():
    doc = json.dumps({"plugins": {"*": {"vulnerabilities": [{
        "title": "Elementor < 4.4.1 - XSS", "fixed_in": "4.4.1",
    }]}}})
    result = parse_wpscan_json(doc, "https://example.test/")
    assert all(t.name != "*" for t in result.technologies)
    assert all(f.component != "*" for f in result.findings)


class _FakeResp:
    status_code = 200

    def __init__(self, data):
        self._data = data

    def json(self):
        return self._data


def test_nvd_provider_extracts_cpe_range_and_rejects_unrelated_product(monkeypatch):
    provider = NVDProvider()
    payload = {"vulnerabilities": [
        {"cve": {
            "id": "CVE-2021-24507",
            "descriptions": [{"lang": "en", "value": "Astra Pro Addon before 3.5.2"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8},
                                            "baseSeverity": "CRITICAL"}]},
            "configurations": [{"nodes": [{"cpeMatch": [{
                "vulnerable": True,
                "criteria": "cpe:2.3:a:brainstormforce:astra:*:*:*:*:pro:wordpress:*:*",
                "versionEndExcluding": "3.5.2",
            }]}]}],
        }},
        {"cve": {
            "id": "CVE-2020-13125",
            "descriptions": [{"lang": "en", "value": "Unrelated addons plugin"}],
            "configurations": [{"nodes": [{"cpeMatch": [{
                "vulnerable": True,
                "criteria": "cpe:2.3:a:brainstormforce:ultimate_addons_for_elementor:*:*:*:*:*:wordpress:*:*",
                "versionEndExcluding": "1.24.2",
            }]}]}],
        }},
    ]}
    monkeypatch.setattr(provider, "_get", lambda *a, **k: _FakeResp(payload))
    vulns = provider.lookup_component("astra", "4.14.6", "theme")
    assert len(vulns) == 1
    v = vulns[0]
    assert v.cve == "CVE-2021-24507"
    assert v.fixed_version == "3.5.2"
    assert v.affected_versions == "< 3.5.2"
    assert version_is_affected(v.installed_version, v.fixed_version,
                               v.affected_versions, v.title) is False

    # CPE for ultimate_addons_for_elementor must not match component elementor.
    assert provider.lookup_component("elementor", "4.4.5", "plugin") == []


def test_intel_filters_versions_and_unknown_component(monkeypatch, tmp_path):
    db = Database(str(tmp_path / "intel.db"))
    db.create_scan("s1", "https://example.test", "example.test", "https", "normal")
    db.add_technology("s1", Technology("elementor", version="4.4.5", category="plugin",
                                       confidence="confirmed", source="whatweb").to_dict())
    db.add_technology("s1", Technology("mystery", version=None, category="plugin",
                                       confidence="medium", source="whatweb").to_dict())
    db.add_technology("s1", Technology("*", version=None, category="plugin",
                                       confidence="low", source="wpscan").to_dict())
    ctx = ScanContext("s1", Target(raw="https://example.test").normalize(),
                      "normal", {}, threading.Event(), db, {})

    monkeypatch.setattr(intel_mod, "provider_status", lambda: [{
        "name": "fake", "enabled": True, "configured": True, "state": "configured",
    }])
    import wpsentinel.settings as settings_mod
    monkeypatch.setattr(settings_mod, "get_settings",
                        lambda: SimpleNamespace(intel_enabled=lambda: True))

    def fake_lookup(component, version, component_type):
        if component == "elementor":
            return [
                Vuln(id="old", cve="CVE-2020-0001", title="Elementor < 4.4.1 - old",
                     severity="medium", component="elementor", component_type="plugin",
                     installed_version=version, fixed_version="4.4.1", sources=["nvd"]),
                Vuln(id="cur", cve="CVE-2026-0002", title="Elementor < 4.4.6 - current",
                     severity="high", component="elementor", component_type="plugin",
                     installed_version=version, fixed_version="4.4.6", sources=["nvd"]),
            ]
        if component == "mystery":
            return [Vuln(id="unk", cve="CVE-2026-0003", title="Mystery < 1.2.0",
                         severity="medium", component="mystery", component_type="plugin",
                         installed_version=None, fixed_version="1.2.0", sources=["nvd"])]
        if component == "*":
            return [Vuln(id="wild", cve="CVE-2026-0004", title="Wildcard",
                         severity="high", component="*", component_type="plugin",
                         installed_version=version, sources=["nvd"])]
        return []

    monkeypatch.setattr(intel_mod, "lookup_component_vulns", fake_lookup)
    stats = intel_mod.run_component_intel(ctx)
    assert stats["components"] == 2  # '*' component is ignored completely
    rows = db.list_findings("s1")
    assert sorted(r["title"] for r in rows) == [
        "Elementor < 4.4.6 - current", "Mystery < 1.2.0",
    ]
    assert all(r["component"] != "*" for r in rows)
    unknown = next(r for r in rows if r["component"] == "mystery")
    assert unknown["status"] == "suspected"
    assert unknown["confidence"] == "low"
    assert "Installed version is unknown" in unknown["description"]


def test_reopen_migration_recalculates_priority_and_filters_legacy_findings(tmp_path):
    path = str(tmp_path / "legacy-scan.db")
    db = Database(path)
    db.create_scan("s1", "https://example.test", "example.test", "https", "normal")
    db.add_finding("s1", Finding(
        id="legacy-cvss0", title="Legacy CVSS 0", severity="medium",
        confidence="medium", status="detected", category="exposure",
        cve=["CVE-2026-0005"], cvss=None, extra={"epss_score": 0.05},
        source_engines=["custom_wp"],
    ).to_dict())
    db.add_finding("s1", Finding(
        id="wpscan-old", title="Elementor < 4.4.1 - XSS", severity="medium",
        confidence="medium", status="suspected", category="known-vulnerabilities",
        component="elementor", component_type="plugin", installed_version="4.4.5",
        fixed_version="4.4.1", source_engines=["wpscan"],
    ).to_dict())
    db.add_finding("s1", Finding(
        id="nvd-star", title="CVE-2015-0001", severity="high",
        confidence="medium", status="suspected", category="known-vulnerabilities",
        component="*", component_type="plugin", source_engines=["intel:nvd"],
    ).to_dict())
    db.add_finding("s1", Finding(
        id="nvd-astra", title="CVE-2021-24507", severity="critical",
        confidence="medium", status="suspected", category="known-vulnerabilities",
        component="astra", component_type="theme", installed_version="4.14.6",
        cve=["CVE-2021-24507"], source_engines=["intel:nvd"],
    ).to_dict())
    db.add_finding("s1", Finding(
        id="unknown-installed", title="Elementor < 4.4.1 - Unknown version",
        severity="medium", confidence="medium", status="suspected",
        category="known-vulnerabilities", component="elementor",
        component_type="plugin", installed_version=None, fixed_version="4.4.1",
        source_engines=["wpscan"],
    ).to_dict())
    db.close()

    # Simulate the legacy persisted state: CVSS 0 with the old formula score.
    raw = sqlite3.connect(path)
    raw.execute("UPDATE findings SET cvss=0.0, priority_score=25, priority_band='INFO' "
                "WHERE id='legacy-cvss0'")
    raw.commit()
    raw.close()

    reopened = Database(path)
    stats = reopened.migration_stats
    assert stats["removed_version"] >= 1
    assert stats["removed_invalid_component"] >= 1
    assert stats["removed_unconstrained_nvd"] >= 1
    assert stats["priority_changed"] >= 1
    assert stats["cvss_normalized"] >= 1
    ids = {r["id"] for r in reopened.list_findings("s1")}
    assert ids == {"legacy-cvss0", "unknown-installed"}
    legacy = reopened.get_finding("s1", "legacy-cvss0")
    assert legacy["cvss"] is None
    assert (legacy["priority_score"], legacy["priority_band"]) == (500, "MEDIUM")
    unknown = reopened.get_finding("s1", "unknown-installed")
    assert unknown["status"] == "suspected"
    assert unknown["confidence"] == "low"
    assert "Installed version is unknown" in unknown["description"]
