"""Tests for deleting scan history."""

from fastapi.testclient import TestClient

from surfacelens.backend.api import app, findings_db, scans_db


def test_delete_scan_removes_metadata_and_findings():
    scan_id = "delete-test"
    scans_db[scan_id] = {
        "scan_id": scan_id,
        "status": "completed",
        "phase": "deep",
        "target_url": "http://example.test",
        "created_at": "2026-01-01T00:00:00Z",
        "completed_at": "2026-01-01T00:00:01Z",
        "total_findings": 1,
        "error": None,
        "spec_loaded": False,
        "recon_metadata": {},
        "keywords": [],
        "review": None,
        "deep_scan": {},
        "stop_requested": False,
        "generated_wordlist": [],
        "request": None,
    }
    findings_db[scan_id] = ["finding"]
    response = TestClient(app).delete(f"/scans/{scan_id}")
    assert response.status_code == 204
    assert scan_id not in scans_db
    assert scan_id not in findings_db


def test_delete_unknown_scan_returns_404():
    response = TestClient(app).delete("/scans/does-not-exist")
    assert response.status_code == 404
