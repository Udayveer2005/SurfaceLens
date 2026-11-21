"""Tests for Phase 2 API controls."""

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
        "review": {"merged_wordlist": ["/api/users"], "delay": 0},
        "deep_scan": {"requested": 0, "total": 0, "stopped": False, "terminal_status": None},
        "stop_requested": False,
        "generated_wordlist": [],
        "request": type("Request", (), {"target_url": "http://example.test", "verify_ssl": True, "custom_headers": {}})(),
    }


def test_deep_scan_requires_review():
    scan_id = "deep-no-review"
    scan = _scan(scan_id)
    scan["review"] = None
    scans_db[scan_id] = scan
    try:
        response = TestClient(app).post(f"/scans/{scan_id}/deep", json={})
        assert response.status_code == 409
    finally:
        scans_db.pop(scan_id, None)


def test_wordlist_download_requires_generated_list():
    scan_id = "deep-wordlist"
    scan = _scan(scan_id)
    scan["generated_wordlist"] = ["/api/users", "/api/orders"]
    scans_db[scan_id] = scan
    try:
        response = TestClient(app).get(f"/scans/{scan_id}/wordlist")
        assert response.status_code == 200
        assert response.text == "/api/users\n/api/orders"
        assert "attachment" in response.headers["content-disposition"]
    finally:
        scans_db.pop(scan_id, None)
        findings_db.pop(scan_id, None)
