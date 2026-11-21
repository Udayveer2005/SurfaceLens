"""Tests for bounded Phase 2 enumeration."""

from unittest.mock import patch

import httpx

from surfacelens.discovery.deep_scan import deep_scan

_REAL_CLIENT = httpx.Client


def _run(responses, paths=None, max_requests=50, stop_requested=None):
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.url.path.startswith("/api/.surfacelens"):
            return httpx.Response(404, request=request)
        value = responses.get(request.url.path, (404, {}))
        status, headers = value
        return httpx.Response(status, headers=headers, request=request)

    with patch("surfacelens.discovery.deep_scan.httpx.Client") as client_cls:
        client = _REAL_CLIENT(transport=httpx.MockTransport(handler), base_url="https://example.test")
        client_cls.return_value = client
        findings, telemetry = deep_scan(
            "https://example.test",
            paths or ["/api/users", "/api/internal/config"],
            delay=0,
            max_requests=max_requests,
            stop_requested=stop_requested,
        )
    return findings, telemetry, calls


def test_catch_all_directory_produces_zero_hits():
    def handler(request):
        if request.url.path.startswith("/api/.surfacelens"):
            return httpx.Response(200, text="fallback", request=request)
        return httpx.Response(200, text="fallback", request=request)

    with patch("surfacelens.discovery.deep_scan.httpx.Client") as client_cls:
        client = _REAL_CLIENT(transport=httpx.MockTransport(handler), base_url="https://example.test")
        client_cls.return_value = client
        findings, telemetry = deep_scan("https://example.test", ["/api/hidden"], delay=0)

    assert findings == []
    assert "/api" in telemetry["catch_all_directories"]


def test_records_live_protected_redirect_and_allow():
    findings, telemetry, calls = _run({
        "/api/users": (200, {"content-type": "application/json"}),
        "/api/internal/config": (401, {"www-authenticate": "Bearer"}),
        "/api/redirect": (302, {"location": "/api/v2/redirect"}),
        "/api/method": (405, {"allow": "GET, HEAD, OPTIONS"}),
    }, ["/api/users", "/api/internal/config", "/api/redirect", "/api/method"])

    assert {finding.path for finding in findings} >= {"/api/users", "/api/internal/config", "/api/redirect", "/api/method"}
    assert any(f.status == 401 for f in findings)
    assert any(f.status == 302 for f in findings)
    assert any(f.method == "HEAD" for f in findings)
    assert telemetry["terminal_status"] is None


def test_stops_on_rate_limit_or_service_unavailable():
    findings, telemetry, calls = _run({"/api/users": (429, {"retry-after": "1"}), "/api/orders": (200, {})}, ["/api/users", "/api/orders"])
    assert telemetry["terminal_status"] == 429
    assert not any(path == "/api/orders" for _, path in calls)


def test_stop_callback_stops_before_candidate():
    findings, telemetry, calls = _run({"/api/users": (200, {})}, ["/api/users"], stop_requested=lambda: True)
    assert findings == []
    assert telemetry["stopped"] is True
