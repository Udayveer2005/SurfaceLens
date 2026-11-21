"""Unit tests for real-world scan configuration and JS bundle discovery."""

from unittest.mock import MagicMock, patch

from surfacelens.backend.api import ScanRequest, _discover_js_bundles


def test_scan_request_defaults_support_real_targets():
    request = ScanRequest(target_url="https://example.test", authorized=True, authorization_allowlist=["https://example.test"])
    assert request.delay == 0.5
    assert request.verify_ssl is True
    assert request.custom_headers == {}


def test_scan_request_accepts_authentication_headers():
    request = ScanRequest(
        target_url="https://example.test",
        delay=0.5,
        verify_ssl=False,
        custom_headers={"Authorization": "Bearer token"},
        authorized=True,
        authorization_allowlist=["https://example.test"],
    )
    assert request.delay == 0.5
    assert request.verify_ssl is False
    assert request.custom_headers["Authorization"] == "Bearer token"


@patch("surfacelens.backend.api.httpx.get")
def test_discovers_same_origin_script_bundles(mock_get):
    response = MagicMock(
        text='''
        <html>
          <script src="/assets/main.abc123.js"></script>
          <script src="https://cdn.example.net/vendor.js"></script>
          <script src="/assets/not-a-script.css"></script>
        </html>
        ''',
    )
    mock_get.return_value = response

    urls = _discover_js_bundles("https://example.test/app", headers={"Authorization": "Bearer token"})

    assert urls == ["https://example.test/assets/main.abc123.js"]
    mock_get.assert_called_once()
    assert mock_get.call_args.kwargs["headers"]["Authorization"] == "Bearer token"


@patch("surfacelens.backend.api.recon")
def test_run_scan_completes_to_awaiting_review(mock_recon):
    from surfacelens.backend.api import ScanStatus, run_scan, scans_db, findings_db
    from surfacelens.models import Finding, Source

    scan_id = "test-run-scan-id"
    request = ScanRequest(
        target_url="https://example.test",
        authorized=True,
        authorization_allowlist=["https://example.test"],
    )
    scans_db[scan_id] = {
        "scan_id": scan_id,
        "status": ScanStatus.PENDING,
        "phase": "recon",
        "target_url": request.target_url,
        "created_at": None,
        "completed_at": None,
        "total_findings": 0,
        "error": None,
        "spec_loaded": False,
        "spec_document": None,
        "recon_metadata": {},
        "keywords": [],
        "review": None,
        "deep_scan": {"requested": 0, "total": 0, "stopped": False, "terminal_status": None},
        "stop_requested": False,
        "generated_wordlist": [],
        "request": request,
    }
    mock_recon.return_value = (
        [Finding(asset="example.test", host="example.test", path="/api/users", source=Source.HTTP, status=200)],
        {"page_title": "Test", "link_text": [], "errors": []},
    )

    try:
        run_scan(scan_id, request)
        assert scans_db[scan_id]["status"] == ScanStatus.AWAITING_REVIEW
        assert scans_db[scan_id]["error"] is None
        assert scans_db[scan_id]["total_findings"] == 1
    finally:
        scans_db.pop(scan_id, None)
        findings_db.pop(scan_id, None)
