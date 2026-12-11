from __future__ import annotations

import json


def test_pages_render(client):
    for path in ["/", "/history", "/how-it-works", "/about", "/report"]:
        response = client.get(path)
        assert response.status_code == 200, path
        assert b"<html" in response.data


def test_scan_api_returns_verdict_score_flags(client):
    response = client.post("/api/scan", json={"url": "http://192.168.0.1/login"})
    assert response.status_code == 200
    data = response.get_json()
    assert data["ok"] is True
    assert data["verdict"] == "likely_phishing"
    assert 0.0 <= data["score"] <= 1.0
    assert isinstance(data["flags"], list) and data["flags"]
    assert all({"name", "label", "detail", "points"} <= set(flag) for flag in data["flags"])


def test_scan_api_rejects_invalid_url(client):
    response = client.post("/api/scan", json={"url": "not a url !!"})
    assert response.status_code == 400
    data = response.get_json()
    assert data["ok"] is False
    assert data["error"]


def test_scan_api_rejects_missing_or_non_string_url(client):
    assert client.post("/api/scan", json={}).status_code == 400
    assert client.post("/api/scan", json={"url": 42}).status_code == 400


def test_scan_api_rejects_non_json_body(client):
    response = client.post("/api/scan", data="hello", content_type="text/plain")
    assert response.status_code == 400


def test_health_endpoint(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "ok"
    assert data["service"] == "phishing-light"


def test_healthz_alias(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"


def test_backward_compatible_check_endpoint(client):
    response = client.post("/api/check", json={"url": "https://www.google.com"})
    assert response.status_code == 200
    data = response.get_json()
    assert data["label"] == "Safe"
    assert data["score"] == 0
    assert isinstance(data["reasons"], list)


def test_check_endpoint_maps_invalid_to_error_shape(client):
    response = client.post("/api/check", json={"url": "not a url !!"})
    assert response.status_code == 400
    data = response.get_json()
    assert data["label"] == "Error"
    assert data["score"] == 0


def test_form_post_renders_result(client):
    response = client.post("/", data={"url": "http://bit.ly/3xYz"})
    assert response.status_code == 200
    assert b"Caution" in response.data
    assert b"URL shortener" in response.data


def test_report_requires_consent(client):
    response = client.post(
        "/report",
        data={"url": "https://evil.example/login", "reason": "looks fake"},
    )
    assert response.status_code == 200
    assert b"confirm" in response.data.lower()


def test_report_stores_url_with_consent(client, app):
    response = client.post(
        "/report",
        data={
            "url": "https://evil.example/login",
            "reason": "looks fake",
            "consent": "y",
        },
        follow_redirects=False,
    )
    assert response.status_code == 302

    with open(app.config["REPORT_STORE"], encoding="utf-8") as handle:
        entries = [json.loads(line) for line in handle if line.strip()]

    assert len(entries) == 1
    assert entries[0]["url"] == "https://evil.example/login"
    assert entries[0]["reason"] == "looks fake"


def test_report_rejects_invalid_url(client):
    response = client.post(
        "/report",
        data={"url": "not a url !!", "reason": "", "consent": "y"},
    )
    assert response.status_code == 200
    assert b"spaces" in response.data.lower()


def test_unknown_page_returns_404(client):
    response = client.get("/does-not-exist")
    assert response.status_code == 404
