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
