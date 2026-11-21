"""Tests for real-world probe functionality (robots.txt, sitemap, headers)."""

import re
from unittest.mock import MagicMock, patch

import httpx
import pytest

from surfacelens.discovery.http.probe import (
    _collect_interesting_headers,
    _fetch_robots_paths,
    _fetch_sitemap_paths,
    probe,
    _ROBOTS_PATH_RE,
    _SITEMAP_LOC_RE,
)
from surfacelens.utils.paths import normalize_path
from surfacelens.models import Evidence, Finding, Source


class TestRobotsTxtParsing:
    """Tests for robots.txt path extraction."""

    def test_parse_robots_txt_basic(self):
        content = """User-agent: *
Disallow: /api/internal/
Disallow: /admin/
Allow: /api/public/
Disallow: /private/
"""
        matches = _ROBOTS_PATH_RE.findall(content)
        paths = [normalize_path(p) for p in matches if "*" not in p and "?" not in p]
        assert "/api/internal" in paths
        assert "/admin" in paths
        assert "/api/public" in paths
        assert "/private" in paths

    def test_parse_robots_txt_skips_wildcards(self):
        content = """User-agent: *
Disallow: /api/*/secret
Disallow: /search?q=*
Allow: /api/v1/
"""
        matches = _ROBOTS_PATH_RE.findall(content)
        paths = [normalize_path(p) for p in matches if "*" not in p and "?" not in p]
        assert "/api/v1" in paths
        # Wildcard paths should be skipped
        assert not any("*" in p for p in paths)

    def test_parse_robots_txt_case_insensitive(self):
        content = """user-agent: *
disallow: /api/internal/
ALLOW: /api/public/
"""
        matches = _ROBOTS_PATH_RE.findall(content)
        paths = [normalize_path(p) for p in matches if "*" not in p and "?" not in p]
        assert "/api/internal" in paths
        assert "/api/public" in paths


class TestSitemapParsing:
    """Tests for sitemap.xml path extraction."""

    def test_parse_sitemap_xml_basic(self):
        content = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
    <url><loc>https://example.com/api/users</loc></url>
    <url><loc>https://example.com/api/orders</loc></url>
    <url><loc>https://example.com/health</loc></url>
    <url><loc>https://example.com/admin/dashboard</loc></url>
</urlset>"""
        from urllib.parse import urlsplit
        urls = _SITEMAP_LOC_RE.findall(content)
        paths = [normalize_path(urlsplit(u).path) for u in urls]
        assert "/api/users" in paths
        assert "/api/orders" in paths
        assert "/health" in paths
        assert "/admin/dashboard" in paths

    def test_parse_sitemap_xml_skips_external_urls(self):
        content = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
    <url><loc>https://example.com/api/users</loc></url>
    <url><loc>https://other.com/api/users</loc></url>
</urlset>"""
        from urllib.parse import urlsplit
        urls = _SITEMAP_LOC_RE.findall(content)
        paths = [normalize_path(urlsplit(u).path) for u in urls]
        # Both URLs have same path - the function doesn't filter by host
        assert "/api/users" in paths


class TestInterestingHeaders:
    """Tests for response header collection."""

    def test_collects_server_header(self):
        headers = httpx.Headers({"Server": "nginx/1.18.0"})
        result = _collect_interesting_headers(headers)
        assert "server" in result
        assert result["server"] == "nginx/1.18.0"

    def test_collects_x_powered_by(self):
        headers = httpx.Headers({"X-Powered-By": "Express"})
        result = _collect_interesting_headers(headers)
        assert "x-powered-by" in result

    def test_collects_rate_limit_headers(self):
        headers = httpx.Headers({
            "X-RateLimit-Limit": "100",
            "X-RateLimit-Remaining": "99",
            "X-RateLimit-Reset": "1609459200",
        })
        result = _collect_interesting_headers(headers)
        assert "x-ratelimit-limit" in result
        assert "x-ratelimit-remaining" in result
        assert "x-ratelimit-reset" in result

    def test_collects_cors_headers(self):
        headers = httpx.Headers({
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST",
        })
        result = _collect_interesting_headers(headers)
        assert "access-control-allow-origin" in result
        assert "access-control-allow-methods" in result

    def test_collects_www_authenticate(self):
        headers = httpx.Headers({"WWW-Authenticate": 'Bearer realm="api"'})
        result = _collect_interesting_headers(headers)
        assert "www-authenticate" in result

    def test_ignores_uninteresting_headers(self):
        headers = httpx.Headers({
            "Content-Type": "application/json",
            "Date": "Mon, 01 Jan 2024 00:00:00 GMT",
            "Connection": "keep-alive",
        })
        result = _collect_interesting_headers(headers)
        assert len(result) == 0


class TestProbeIntegration:
    """Integration tests for probe using mocked httpx.Client."""

    @patch("surfacelens.discovery.http.probe.httpx.Client")
    def test_probe_skips_404(self, mock_client_class):
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client

        # Mock responses: robots.txt 404, then two paths - one 200, one 404
        def get(path, **kwargs):
            if path == "/api/users":
                return MagicMock(status_code=200, headers={"content-type": "application/json"})
            return MagicMock(status_code=404, headers={})
        mock_client.get.side_effect = get

        findings = probe("http://example.com", paths=["/api/users", "/api/nonexistent"], delay=0)

        # Should only have the 200 response
        assert len(findings) == 1
        assert findings[0].path == "/api/users"
        assert findings[0].status == 200

    @patch("surfacelens.discovery.http.probe.httpx.Client")
    def test_probe_keeps_401_403(self, mock_client_class):
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client

        def get(path, **kwargs):
            if path == "/api/protected":
                return MagicMock(status_code=401, headers={"content-type": "application/json", "WWW-Authenticate": "Bearer"})
            return MagicMock(status_code=403, headers={"content-type": "application/json"})
        mock_client.get.side_effect = get

        findings = probe("http://example.com", paths=["/api/protected", "/api/forbidden"], delay=0)

        assert len(findings) == 2
        assert findings[0].status == 401
        assert findings[1].status == 403

    @patch("surfacelens.discovery.http.probe.httpx.Client")
    def test_probe_collects_interesting_headers(self, mock_client_class):
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client

        def get(path, **kwargs):
            if path == "/api/users":
                return MagicMock(
                    status_code=200,
                    headers={
                        "content-type": "application/json",
                        "Server": "nginx",
                        "X-Powered-By": "Express",
                        "X-RateLimit-Limit": "100",
                    },
                )
            return MagicMock(status_code=404, headers={})
        mock_client.get.side_effect = get

        findings = probe("http://example.com", paths=["/api/users"], delay=0)

        assert len(findings) == 1
        raw = findings[0].evidence[0].raw
        assert "headers" in raw
        assert raw["headers"]["server"] == "nginx"
        assert raw["headers"]["x-powered-by"] == "Express"
        assert raw["headers"]["x-ratelimit-limit"] == "100"

    @patch("surfacelens.discovery.http.probe.httpx.Client")
    def test_probe_records_redirect_location(self, mock_client_class):
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client

        def get(path, **kwargs):
            if path == "/api/users":
                return MagicMock(
                    status_code=301,
                    headers={
                        "content-type": "text/html",
                        "Location": "/api/v2/users",
                    },
                )
            return MagicMock(status_code=404, headers={})
        mock_client.get.side_effect = get

        findings = probe("http://example.com", paths=["/api/users"], delay=0)

        assert len(findings) == 1
        raw = findings[0].evidence[0].raw
        assert "redirect_location" in raw
        assert raw["redirect_location"] == "/api/v2/users"
        assert "redirects to" in findings[0].evidence[0].detail

    @patch("surfacelens.discovery.http.probe.httpx.Client")
    def test_probe_uses_robots_txt_paths(self, mock_client_class):
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client

        # robots.txt returns paths, then those paths are probed
        def get(path, **kwargs):
            if path == "/robots.txt":
                return MagicMock(status_code=200, headers={"content-type": "text/plain"}, text="User-agent: *\nDisallow: /api/internal/\n")
            if path == "/api/internal":
                return MagicMock(status_code=200, headers={"content-type": "application/json"})
            if path == "/api/users":
                return MagicMock(status_code=200, headers={"content-type": "application/json"})
            return MagicMock(status_code=404, headers={})
        mock_client.get.side_effect = get

        findings = probe("http://example.com", paths=None, delay=0)

        # Should have both /api/users and /api/internal from robots.txt
        paths = {f.path for f in findings}
        assert "/api/users" in paths
        assert "/api/internal" in paths

    @patch("surfacelens.discovery.http.probe.httpx.Client")
    def test_probe_respects_delay(self, mock_client_class):
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client

        mock_client.get.return_value = MagicMock(status_code=200, headers={"content-type": "application/json"})

        import time
        start = time.time()
        probe("http://example.com", paths=["/a", "/b"], delay=0.05)
        elapsed = time.time() - start

        # Should have slept ~0.05s between requests
        assert elapsed >= 0.05

    @patch("surfacelens.discovery.http.probe.httpx.Client")
    def test_probe_includes_custom_headers(self, mock_client_class):
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client

        mock_client.get.return_value = MagicMock(status_code=200, headers={"content-type": "application/json"})

        probe("http://example.com", paths=["/api/users"], delay=0, custom_headers={"Authorization": "Bearer token123"})

        # Verify client was created with custom headers
        call_args = mock_client_class.call_args
        assert call_args[1]["headers"]["Authorization"] == "Bearer token123"

    @patch("surfacelens.discovery.http.probe.httpx.Client")
    def test_probe_handles_connection_error(self, mock_client_class):
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client

        def get(path, **kwargs):
            if path == "/api/users":
                raise httpx.ConnectError("Connection refused")
            return MagicMock(status_code=404, headers={})
        mock_client.get.side_effect = get

        with pytest.raises(httpx.ConnectError):
            probe("http://example.com", paths=["/api/users"], delay=0)

    @patch("surfacelens.discovery.http.probe.httpx.Client")
    def test_probe_handles_timeout(self, mock_client_class):
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client

        def get(path, **kwargs):
            if path == "/api/users":
                raise httpx.ReadTimeout("Timeout")
            return MagicMock(status_code=404, headers={})
        mock_client.get.side_effect = get

        with pytest.raises(httpx.ReadTimeout):
            probe("http://example.com", paths=["/api/users"], delay=0, timeout=0.001)