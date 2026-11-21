"""Tests for the Phase 1 review endpoint."""

from fastapi.testclient import TestClient

from surfacelens.backend.api import app, findings_db, scans_db


def _scan(scan_id: str) -> dict:
    return {
        "scan_id": scan_id,
        "status": "awaiting_review",
        "phase": "recon",
        "target_url": "http://example.test",
        "created_at": "2026-01-01T00:00:00Z",
        "completed_at": "2026-01-01T00:00:01Z",
        "total_findings": 0,
        "error": None,
        "spec_loaded": False,
        "recon_metadata": {},
        "keywords": [],
        "review": None,
        "request": None,
    }


def test_review_endpoint_stores_merged_candidates():
    scan_id = "review-test"
    scans_db[scan_id] = _scan(scan_id)
    findings_db[scan_id] = []
    try:
        response = TestClient(app).post(f"/scans/{scan_id}/review", json={
            "approved_keywords": ["users"],
            "uploaded_wordlist": "/api/custom # comment\n/api/users\n",
            "uploaded_filename": "candidates.txt",
            "bundled_list": "small",
            "delay": 0.5,
        })
        assert response.status_code == 200
        data = response.json()
        assert "/api/custom" in data["merged_candidates"]
        assert data["estimate"]["estimated_requests"] == len(data["merged_candidates"])
        assert scans_db[scan_id]["review"]["uploaded_wordlist"] == ["/api/custom", "/api/users"]
    finally:
        scans_db.pop(scan_id, None)
        findings_db.pop(scan_id, None)


def test_review_endpoint_rejects_invalid_upload():
    scan_id = "review-invalid"
    scans_db[scan_id] = _scan(scan_id)
    try:
        response = TestClient(app).post(f"/scans/{scan_id}/review", json={
            "uploaded_wordlist": "/api/users",
            "uploaded_filename": "candidates.csv",
        })
        assert response.status_code == 400
        assert ".txt" in response.json()["detail"]
    finally:
        scans_db.pop(scan_id, None)
