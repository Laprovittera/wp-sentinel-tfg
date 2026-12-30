"""SARIF + OSV export tests (schema shape, no live network)."""

import json

from wpsentinel.models import Evidence, Finding
from wpsentinel.storage.database import Database
from wpsentinel.reporting.sarif import render_sarif
from wpsentinel.reporting.osv import render_osv


def _mkdb(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    db.create_scan("scan-1", "https://example.com/", "example.com", "https",
                   "normal")
    f1 = Finding(
        id="f1", scan_id="scan-1", title="User enumeration via REST API",
        description="wp-json/users exposes author names.",
        severity="high", confidence="confirmed", status="confirmed",
        category="rest-api", url="https://example.com/wp-json/wp/v2/users",
        component="WordPress", installed_version="6.4.2",
        fixed_version="6.4.3", cvss=8.1, cve=["CVE-2023-1234"],
        remediation="Restrict access to the REST users endpoint.",
        references=["https://nvd.nist.gov/vuln/detail/CVE-2023-1234"],
        evidence=[Evidence(type="http", description="users list returned",
                           body_snippet="admin", status_code=200,
                           headers={}, request="GET ...",
                           response="HTTP 200")],
    )
    f2 = Finding(
        id="f2", scan_id="scan-1", title="Debug log exposed",
        description="debug.log publicly readable.",
        severity="critical", confidence="confirmed", status="confirmed",
        category="config-exposure", url="https://example.com/debug.log",
        component="WordPress",
        evidence=[Evidence(type="http", description="reachable",
                           body_snippet="PHP Notice", status_code=200,
                           headers={}, request="GET ...",
                           response="HTTP 200")],
    )
    db.add_finding("scan-1", f1.to_dict())
    db.add_finding("scan-1", f2.to_dict())
    db.save_target({
        "scan_id": "scan-1", "raw": "https://example.com/", "host": "example.com",
        "ip": None, "is_wordpress": True, "fingerprint": {}, "dns_ok": True,
        "dns_ips": [], "reachable": True, "base_url": "https://example.com",
        "authorized": False, "created_at": 1.0,
    })
    return db


def test_sarif_shape(tmp_path):
    db = _mkdb(tmp_path)
    doc = json.loads(render_sarif("scan-1", db))
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "WP Sentinel Pro by Pentware"
    assert len(run["results"]) == 2
    by_title = {r["message"]["text"]: r for r in run["results"]}
    assert "User enumeration via REST API" in by_title
    rest = by_title["User enumeration via REST API"]
    assert rest["level"] == "error"  # high
    assert rest["properties"]["cves"] == ["CVE-2023-1234"]
    assert rest["properties"]["cvss"] == 8.1
    assert rest["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] \
        == "https://example.com/wp-json/wp/v2/users"
    assert "region" not in rest["locations"][0]["physicalLocation"]
    assert rest["properties"]["evidence"][0]["body_snippet"] == "admin"
    rest_rule = next(rule for rule in run["tool"]["driver"]["rules"]
                     if rule["id"] == rest["ruleId"])
    assert rest_rule["help"]["text"] == "Restrict access to the REST users endpoint."
    assert "help" not in rest_rule["properties"]
    crit = by_title["Debug log exposed"]
    assert crit["level"] == "error"
    assert crit["rank"] == 10.0



def test_sarif_absolute_uris_and_no_positionless_regions(tmp_path):
    db = _mkdb(tmp_path)
    db.add_finding("scan-1", Finding(
        id="f3", scan_id="scan-1", title="Relative path finding",
        description="uses a path-only URL", severity="medium",
        category="relative-path", url="/wp-json/wp/v2/users",
        parameter="author", evidence=[Evidence(
            type="http", description="relative evidence", body_snippet="relative snippet")],
    ).to_dict())
    doc = json.loads(render_sarif("scan-1", db))
    run = doc["runs"][0]
    assert "informationUri" not in run["tool"]["driver"]
    for rule in run["tool"]["driver"]["rules"]:
        assert "helpUri" not in rule
        assert "ruleIndex" not in rule
    for result in run["results"]:
        for location in result.get("locations", []):
            physical = location["physicalLocation"]
            uri = physical["artifactLocation"]["uri"]
            assert uri.startswith("https://example.com")
            assert "region" not in physical
        assert "your-org" not in json.dumps(result)
    relative = next(r for r in run["results"]
                    if r["properties"]["category"] == "relative-path")
    assert relative["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == \
        "https://example.com/wp-json/wp/v2/users"
    assert relative["properties"]["parameter"] == "author"
    assert relative["properties"]["evidence"][0]["body_snippet"] == "relative snippet"
    assert "your-org" not in json.dumps(doc)

def test_sarif_rules_deduplicated(tmp_path):
    db = _mkdb(tmp_path)
    doc = json.loads(render_sarif("scan-1", db))
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    ids = {r["id"] for r in rules}
    assert "WP-SENTINEL/rest-api" in ids
    assert "WP-SENTINEL/config-exposure" in ids
    # ruleIndex belongs on results and resolves against the ordered driver rules.
    assert all("ruleIndex" not in rule for rule in rules)
    index_by_id = {rule["id"]: index for index, rule in enumerate(rules)}
    for result in doc["runs"][0]["results"]:
        assert result["ruleIndex"] == index_by_id[result["ruleId"]]
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]


def test_sarif_tags_are_unique_and_preserve_order(tmp_path):
    db = _mkdb(tmp_path)
    # Same rule/category as another finding, with repeated CVEs both within a
    # finding and across findings: rule tags must be deduplicated in first-seen
    # order, never sorted/dropped arbitrarily.
    db.add_finding("scan-1", Finding(
        id="f-tags-2", scan_id="scan-1", title="A duplicate tag finding",
        description="first in report order", severity="high", confidence="medium",
        status="detected", category="known-vulnerabilities",
        cve=["CVE-2024-0002", "CVE-2024-0001", "CVE-2024-0002"],
    ).to_dict())
    db.add_finding("scan-1", Finding(
        id="f-tags-3", scan_id="scan-1", title="B duplicate tag finding",
        description="second in report order", severity="high", confidence="medium",
        status="detected", category="known-vulnerabilities",
        cve=["CVE-2024-0001", "CVE-2024-0003", "CVE-2024-0002"],
    ).to_dict())
    doc = json.loads(render_sarif("scan-1", db))
    run = doc["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert len({rule["id"] for rule in rules}) == len(rules)
    rule = next(r for r in rules if r["id"] == "WP-SENTINEL/known-vulnerabilities")
    assert rule["properties"]["tags"] == [
        "CVE-2024-0002", "CVE-2024-0001", "CVE-2024-0003",
    ]
    assert len(rule["properties"]["tags"]) == len(set(rule["properties"]["tags"]))
    # Results' convenience cves list is also duplicate-free, preserving order.
    result_tags = [r["properties"].get("cves", []) for r in run["results"]
                   if r["ruleId"] == "WP-SENTINEL/known-vulnerabilities"]
    for cves in result_tags:
        assert len(cves) == len(set(cves))
        assert cves[:2] == ["CVE-2024-0002", "CVE-2024-0001"] or \
            cves[:2] == ["CVE-2024-0001", "CVE-2024-0003"]
    # Any result-level tags emitted by future code must also be unique.
    for result in run["results"]:
        tags = result.get("properties", {}).get("tags")
        if isinstance(tags, list):
            assert len(tags) == len(set(tags))


def test_osv_shape(tmp_path):
    db = _mkdb(tmp_path)
    recs = json.loads(render_osv("scan-1", db))
    assert isinstance(recs, list) and len(recs) == 2
    rest = next(r for r in recs if r["id"] == "CVE-2023-1234")
    assert rest["schema_version"] == "1.6.0"
    assert rest["aliases"] == ["CVE-2023-1234"]
    assert rest["affected"][0]["package"]["name"] == "WordPress"
    assert rest["affected"][0]["package"]["ecosystem"] == "Packagist"
    assert rest["severity"][0]["score"] == 8.1
    assert any(r["url"].startswith("https://nvd") for r in rest["references"])
    assert rest["database_specific"]["severity"] == "high"


def test_osv_generates_id_without_cve(tmp_path):
    db = _mkdb(tmp_path)
    recs = json.loads(render_osv("scan-1", db))
    no_cve = next(r for r in recs if not r.get("aliases"))
    assert no_cve["id"].startswith("WPSENTINEL-")


def test_report_json_carries_pentware_branding(tmp_path):
    from wpsentinel.reporting.report import build_report, render_json

    db = _mkdb(tmp_path)
    report = build_report("scan-1", db)
    doc = json.loads(render_json(report))
    assert doc["tool"] == "WP Sentinel Pro by Pentware"
    assert doc["tool_version"] == "2.0.0"


def test_report_markdown_carries_pro_branding(tmp_path):
    from wpsentinel.reporting.report import build_report, render_markdown

    db = _mkdb(tmp_path)
    report = build_report("scan-1", db)
    md = render_markdown(report)
    assert "WP Sentinel Pro by Pentware" in md


def test_report_html_carries_pentware_palette(tmp_path):
    from wpsentinel.reporting.report import build_report, render_html

    db = _mkdb(tmp_path)
    report = build_report("scan-1", db)
    html = render_html(report)
    assert "WP Sentinel Pro by Pentware" in html
    assert "#0A0D0E" in html
    assert "#1FAE6D" in html
