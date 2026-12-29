"""Risk scoring tests."""

from wpsentinel.core.risk import score_finding, risk_summary


def test_critical_confirmed_scores_high():
    f = {
        "severity": "critical", "confidence": "confirmed", "status": "confirmed",
        "cvss": 9.8, "title": "Unauthenticated RCE", "category": "rce",
        "evidence": [{"x": 1}, {"x": 2}, {"x": 3}],
    }
    s = score_finding(f)
    assert s["label"] == "Critical"
    assert s["score"] >= 8.5


def test_info_suspected_scores_low():
    f = {
        "severity": "info", "confidence": "low", "status": "detected",
        "title": "Server header disclosed", "category": "information-disclosure",
        "evidence": [],
    }
    s = score_finding(f)
    assert s["label"] in ("Info", "Low")
    assert s["score"] < 3.0


def test_medium_suspected_between():
    f = {
        "severity": "medium", "confidence": "medium", "status": "suspected",
        "title": "Plugin vuln", "category": "known-vulnerabilities",
        "installed_version": "1.0", "affected_versions": "<=1.0", "evidence": [],
    }
    s = score_finding(f)
    assert 3.0 <= s["score"] <= 7.0


def test_fixed_version_reduces_score():
    a = {"severity": "high", "confidence": "high", "status": "confirmed",
         "title": "X", "category": "xss", "evidence": [], "fixed_version": "2.0"}
    b = dict(a)
    b["fixed_version"] = None
    assert score_finding(a)["score"] < score_finding(b)["score"]


def test_risk_summary_counts():
    findings = [
        {"severity": "critical", "confidence": "confirmed", "status": "confirmed",
         "title": "a", "category": "rce", "evidence": [1, 2, 3]},
        {"severity": "high", "confidence": "high", "status": "confirmed",
         "title": "b", "category": "xss", "evidence": [1, 2]},
        {"severity": "low", "confidence": "low", "status": "suspected",
         "title": "c", "category": "info", "evidence": []},
    ]
    s = risk_summary(findings)
    assert s["counts"]["critical"] == 1
    assert s["counts"]["high"] == 1
    assert s["counts"]["low"] == 1
    assert s["level"] in ("medium", "high")
    assert len(s["top"]) == 3
    assert s["top"][0]["risk"]["score"] >= s["top"][1]["risk"]["score"]


def test_risk_summary_empty():
    s = risk_summary([])
    assert s["score"] == 0.0
    assert s["counts"]["critical"] == 0
