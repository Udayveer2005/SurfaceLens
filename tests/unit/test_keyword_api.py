"""API tests for persisted Phase 2 keyword candidates."""

from fastapi.testclient import TestClient

from surfacelens.backend.api import app, findings_db, scans_db


def test_keyword_endpoint_returns_review_candidates():
    scan_id = "keyword-test"
    scans_db[scan_id] = {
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
        "keywords": [{"keyword": "users", "count": 2, "sources": ["path", "javascript"]}],
        "request": None,
    }
    findings_db[scan_id] = []
    try:
        response = TestClient(app).get(f"/scans/{scan_id}/keywords")
        assert response.status_code == 200
        assert response.json()["keywords"] == [{"keyword": "users", "count": 2, "sources": ["path", "javascript"]}]
    finally:
        scans_db.pop(scan_id, None)
        findings_db.pop(scan_id, None)


def test_keyword_endpoint_rejects_unknown_scan():
    response = TestClient(app).get("/scans/does-not-exist/keywords")
    assert response.status_code == 404
