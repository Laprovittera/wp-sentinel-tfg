"""Web backend product-layer tests: Pentware branding on API + UI."""

from fastapi.testclient import TestClient

from wpsentinel.web.backend import app

client = TestClient(app)


def test_health_reports_pro_service():
    r = client.get("/api/health")
    assert r.status_code == 200
    data = r.json()
    assert data["service"] == "WP Sentinel Pro by Pentware"
    assert data["version"] == "2.0.0"


def test_index_serves_pentware_branding():
    r = client.get("/")
    assert r.status_code == 200
    html = r.text
    assert "WP Sentinel Pro by Pentware" in html or "PENTWARE" in html
    assert "#0A0D0E" in html
    assert "#1FAE6D" in html