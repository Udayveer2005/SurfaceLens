"""Tests for spec source validation at scan creation."""

from fastapi.testclient import TestClient

from surfacelens.backend.api import app


def _payload():
    return {
        "target_url": "http://example.test",
        "authorized": True,
        "authorization_allowlist": ["http://example.test"],
    }


def test_scan_accepts_uploaded_spec_and_validates_it():
    payload = _payload()
    payload.update({"spec_filename": "api.yaml", "spec_content": "openapi: 3.0.0\npaths: {}"})
    response = TestClient(app).post("/scans", json=payload)
    assert response.status_code == 200
    assert response.json()["spec_loaded"] is True


def test_scan_rejects_invalid_spec():
    payload = _payload()
    payload.update({"spec_filename": "api.yaml", "spec_content": "not: an api"})
    response = TestClient(app).post("/scans", json=payload)
    assert response.status_code == 400
    assert "OpenAPI" in response.json()["detail"]


def test_scan_rejects_multiple_spec_sources():
    payload = _payload()
    payload.update({"spec_filename": "api.yaml", "spec_content": "openapi: 3.0.0\npaths: {}", "spec_url": "https://example.test/api.yaml"})
    response = TestClient(app).post("/scans", json=payload)
    assert response.status_code == 400
    assert "only one" in response.json()["detail"]
