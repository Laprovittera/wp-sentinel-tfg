"""Panel parity regressions: engines, counters, coverage and WPScan state."""

import json
import threading
from pathlib import Path
from types import SimpleNamespace

from wpsentinel.core.surface import coverage
from wpsentinel.models import EngineResult, EngineState, Finding
from wpsentinel.reporting.report import build_report
from wpsentinel.storage.database import Database
from wpsentinel.web import backend


def _engine(scan_id, name, state=EngineState.COMPLETED, duration=1.0,
            exit_code=0, summary="", stats=None, output_file=None):
    return EngineResult(
        engine=name, scan_id=scan_id, state=state, duration=duration,
        exit_code=exit_code, summary=summary, stats=stats or {},
        output_file=output_file,
    )


def _make_db(tmp_path):
    db = Database(str(tmp_path / "panel.db"))
    db.create_scan("s1", "https://example.test", "example.test", "https", "normal",
                   status="completed")
    db.save_target({
        "scan_id": "s1", "raw": "https://example.test", "host": "example.test",
        "ip": "203.0.113.10", "base_url": "https://example.test",
        "authorized": False, "is_wordpress": True, "fingerprint": {},
    })
    # Deliberately divergent severity vs priority_band: the panel/API must
    # use the persisted priority_band exactly like the HTML report.
    db.add_finding("s1", Finding(
        id="f-crit", title="CVE critical", severity="info", confidence="medium",
        status="detected", category="sqli", cve=["CVE-2024-0001"], cvss=9.8,
        source_engines=["wapiti", "sstimap"], extra={"epss_score": 0.95},
    ).to_dict())  # severity info -> priority CRITICAL
    db.add_finding("s1", Finding(
        id="f-low", title="High severity low priority", severity="high",
        confidence="medium", status="detected", category="exposure",
        cve=["CVE-2024-0002"], cvss=8.0, source_engines=["custom_wp"],
        extra={"epss_score": 0.10},
    ).to_dict())  # severity high -> priority LOW
    db.add_finding("s1", Finding(
        id="f-med", title="Nikto finding", severity="medium", confidence="medium",
        status="detected", category="server-misconfiguration",
        source_engines=["nikto"],
    ).to_dict())

    for e in (
        _engine("s1", "httpx", duration=1.0, summary="1 HTTP services"),
        _engine("s1", "wapiti", duration=3.0, summary="wapiti crawled"),
        _engine("s1", "sstimap", duration=0.5, summary="no template injection"),
        _engine("s1", "custom_wp", duration=2.0, summary="wp checks"),
        _engine("s1", "nikto", duration=2.5, summary="nikto findings"),
        _engine("s1", "wpscan", duration=0.8, exit_code=4,
                summary="0 findings, 0 technologies",
                stats={"plugins": 0, "themes": 0, "users": 0}),
    ):
        db.upsert_engine_result("s1", e)
    return db


def test_finding_counts_uses_priority_band_not_severity(tmp_path):
    db = _make_db(tmp_path)
    assert db.finding_counts("s1") == {
        "critical": 1, "high": 0, "medium": 1, "low": 1, "info": 0, "total": 3,
    }


def test_scan_detail_engines_and_counts_match_html_report(tmp_path, monkeypatch):
    db = _make_db(tmp_path)
    monkeypatch.setattr(backend, "get_db", lambda: db)
    detail = backend.scan_detail("s1")
    report = build_report("s1", db)

    for band in ("critical", "high", "medium", "low", "info"):
        assert detail["findings"][band] == report["priority_counts"][band]
    assert detail["findings"]["total"] == sum(report["priority_counts"].values()) == 3

    detail_engines = {e["engine"]: e for e in detail["engines"]}
    report_engines = {e["engine"]: e for e in report["engines"]}
    # Same per-engine finding counts as the HTML report.
    for name in ("httpx", "wapiti", "sstimap", "custom_wp", "nikto", "wpscan"):
        assert detail_engines[name]["findings"] == report_engines[name]["findings"]
    assert detail_engines["wapiti"]["findings"] == 1
    assert detail_engines["sstimap"]["findings"] == 1
    assert detail_engines["custom_wp"]["findings"] == 1
    assert detail_engines["nikto"]["findings"] == 1
    # Legacy WPScan row marked completed with exit 4 is normalized to failed
    # with the abort reason instead of a silent completed/0 result.
    wpscan = detail_engines["wpscan"]
    assert wpscan["state"] == "failed"
    assert "database missing or update required" in wpscan["error"]
    assert "WPScan" in wpscan["summary"] and "database" in wpscan["summary"]
    assert report_engines["wpscan"]["state"] == "failed"


def test_coverage_counts_real_findings_by_capability_and_engine(tmp_path):
    db = _make_db(tmp_path)
    cov = coverage("s1", db)
    # wapiti + sstimap both cover params_testing, and one finding lists both:
    # total must be unique (1) with a per-engine breakdown (1 each).
    params = cov["covered"]["params_testing"]
    assert params["findings"] == 1
    assert params["by_engine"] == {"wapiti": 1, "sstimap": 1}
    assert cov["covered"]["crawling"]["findings"] == 1
    assert cov["covered"]["crawling"]["by_engine"]["wapiti"] == 1
    # exposure covered by custom_wp and nikto -> two distinct findings.
    exposure = cov["covered"]["exposure"]
    assert exposure["findings"] == 2
    assert exposure["by_engine"]["custom_wp"] == 1
    assert exposure["by_engine"]["nikto"] == 1
    engine_results = {e["engine"]: e for e in cov["engine_results"]}
    assert engine_results["wapiti"]["findings"] == 1
    assert engine_results["nikto"]["findings"] == 1
    # Failed WPScan is not counted as a successfully run engine.
    assert engine_results["wpscan"]["state"] == "failed"
    assert cov["summary"]["engines_run"] == 5


def test_wpscan_legacy_output_file_reason_has_priority(tmp_path):
    db = Database(str(tmp_path / "legacy-wpscan.db"))
    db.create_scan("s2", "https://example.test", "example.test", "https", "normal",
                   status="completed")
    (tmp_path / "wpscan.json").write_text(json.dumps({
        "scan_aborted": "Update required, you can not run a scan if a database file is missing.",
    }), encoding="utf-8")
    out_log = tmp_path / "wpscan.out.log"
    out_log.write_text("", encoding="utf-8")
    db.upsert_engine_result("s2", _engine(
        "s2", "wpscan", state=EngineState.COMPLETED, duration=0.8, exit_code=4,
        summary="0 findings, 0 technologies", stats={"plugins": 0},
        output_file=str(out_log),
    ))
    row = db.get_engine_result("s2", "wpscan")
    assert row["state"] == "failed"
    assert "Update required" in row["error"]
    assert row["stats"]["aborted"] is True
    assert "Update required" in row["summary"]


def test_base_engine_honors_parsed_failure_state(monkeypatch):
    from wpsentinel.engines import process as process_mod
    from wpsentinel.engines.base import BaseEngine, ParsedResult, ScanContext
    from wpsentinel.target import Target

    class _AbortEngine(BaseEngine):
        name = "abort_stub"
        command = "true"
        success_exit_codes = (0, 4)  # even if 4 were accepted, parsed failure wins

        def version_string(self):
            return "1.0"

        def find_binary(self):
            return "/bin/true"

        def build_command(self, ctx):
            return ["true"]

        def parse(self, stdout, stderr, ctx):
            return ParsedResult(
                summary="WPScan aborted: Update required",
                stats={"aborted": True},
                extra={"state": "failed", "error": "Update required"},
            )

    class _FakeDB:
        def __init__(self):
            self.results = {}

        def upsert_engine_result(self, scan_id, result):
            self.results[result.engine] = result

        def add_log(self, *args, **kwargs):
            pass

    fake_proc = SimpleNamespace(exit_code=4, timed_out=False, cancelled=False,
                                duration=0.1, output_file=None, stderr="")
    monkeypatch.setattr(process_mod, "run_process", lambda *a, **k: fake_proc)
    ctx = ScanContext("s1", Target(raw="https://example.test").normalize(),
                      "normal", {}, threading.Event(), _FakeDB(), {})
    result = _AbortEngine().run(ctx)
    assert result.state == EngineState.FAILED
    assert result.error == "Update required"
    assert "aborted" in result.summary


def test_panel_engine_table_counters_coverage_and_wpscan_markup():
    root = Path(__file__).parents[1]
    html = (root / "wpsentinel" / "web" / "static" / "index.html").read_text(encoding="utf-8")
    # Engines table mirrors the HTML report columns and never renders dicts.
    for header in ("<th>MOTOR</th>", "<th>ESTADO</th>", "<th>DURACIÓN</th>",
                   "<th>HALLAZGOS</th>", "<th>RESUMEN</th>"):
        assert header in html
    assert "function engineName(value)" in html
    assert "const name = engineName(item);" in html
    assert "function engineRowHtml(e)" in html
    assert "function setEngine(name,state,extra)" in html
    # Counters: backend priority counts on load + recompute after findings.
    assert "setCounts(d.findings || {});" in html
    assert "findingCache = fd.findings; renderFindings(); renderCounts();" in html
    assert "const band=String(f.priority_band||'INFO').trim().toLowerCase();" in html
    # Coverage shows per-capability totals and per-engine breakdown.
    assert "Por motor:" in html
    assert "info.by_engine" in html
