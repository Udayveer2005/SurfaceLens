"""Tests for Phase 1 passive-first reconnaissance."""

from unittest.mock import MagicMock, patch

import httpx

from surfacelens.discovery.recon import recon
from surfacelens.models import Source


class FakeClient:
    def __init__(self, transport, **kwargs):
        self.transport = transport
        self.requests = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def get(self, url, **kwargs):
        self.requests.append(url)
        request = httpx.Request("GET", url)
        return self.transport.handle_request(request)


def test_recon_collects_metadata_without_wordlist_enumeration():
    requested = []

    def handler(request):
        requested.append(request.url.path)
        responses = {
            "/": (200, "text/html", '<title>Example Portal</title><script src="/assets/app.js"></script>'),
            "/assets/app.js": (200, "application/javascript", 'fetch("/api/from-js");\n//# sourceMappingURL=app.js.map'),
            "/assets/app.js.map": (200, "application/json", '{"version":3,"sources":["src/app.ts"]}'),
            "/robots.txt": (200, "text/plain", "User-agent: *\nDisallow: /private/\n"),
            "/sitemap.xml": (200, "application/xml", "<urlset><url><loc>https://example.test/docs</loc></url></urlset>"),
            "/sitemap_index.xml": (404, "text/plain", ""),
            "/openapi.json": (200, "application/json", "{}"),
            "/openapi.yaml": (404, "text/plain", ""),
            "/swagger.json": (404, "text/plain", ""),
            "/docs": (200, "text/html", "docs"),
            "/api-docs": (404, "text/plain", ""),
        }
        status, content_type, body = responses.get(request.url.path, (404, "text/plain", ""))
        return httpx.Response(status, headers={"content-type": content_type}, text=body, request=request)

    transport = httpx.MockTransport(handler)
    with patch("surfacelens.discovery.recon.httpx.Client", lambda **kwargs: FakeClient(transport, **kwargs)), \
         patch("surfacelens.discovery.recon.crawl", return_value=[]):
        findings, metadata = recon("https://example.test", max_pages=1)

    assert metadata["scripts"] == ["https://example.test/assets/app.js"]
    assert metadata["sourcemaps"] == ["https://example.test/assets/app.js.map"]
    assert metadata["spec_candidates"] == [
        {"path": "/openapi.json", "status": 200},
        {"path": "/docs", "status": 200},
    ]
    assert any(f.path == "/api/from-js" and f.source == Source.JAVASCRIPT for f in findings)
    assert any(f.path == "/" and f.status == 200 for f in findings)
    assert "/api/users" not in requested
    assert "/api/from-js" not in requested


def test_recon_skips_404_metadata_and_keeps_protected_responses():
    def handler(request):
        if request.url.path == "/":
            return httpx.Response(401, headers={"content-type": "application/json"}, request=request)
        return httpx.Response(404, headers={"content-type": "text/plain"}, request=request)

    transport = httpx.MockTransport(handler)
    with patch("surfacelens.discovery.recon.httpx.Client", lambda **kwargs: FakeClient(transport, **kwargs)), \
         patch("surfacelens.discovery.recon.crawl", return_value=[]):
        findings, metadata = recon("https://example.test", max_pages=1)

    assert any(f.path == "/" and f.status == 401 for f in findings)
    assert not any(f.path == "/robots.txt" for f in findings)
    assert metadata["spec_candidates"] == []


def test_recon_page_title_is_stored_as_evidence():
    def handler(request):
        body = '<html><title>Operations Console</title></html>' if request.url.path == "/" else ""
        return httpx.Response(200 if request.url.path == "/" else 404, headers={"content-type": "text/html"}, text=body, request=request)

    transport = httpx.MockTransport(handler)
    with patch("surfacelens.discovery.recon.httpx.Client", lambda **kwargs: FakeClient(transport, **kwargs)), \
         patch("surfacelens.discovery.recon.crawl", return_value=[]):
        findings, _ = recon("https://example.test", max_pages=1)

    homepage = next(f for f in findings if f.path == "/")
    assert homepage.evidence[0].raw["title"] == "Operations Console"


def test_recon_strips_html_tags_from_links_and_can_skip_crawler():
    def handler(request):
        if request.url.path == "/":
            body = (
                '<html><title>Uni Portal</title>'
                '<a href="/admissions" class="btn"><span>Admissions</span> <img src="x.png" alt="icon"/></a>'
                '<a href="/news">' + ("word " * 12) + '</a>'
                '</html>'
            )
            return httpx.Response(200, headers={"content-type": "text/html"}, text=body, request=request)
        return httpx.Response(404, headers={"content-type": "text/plain"}, request=request)

    transport = httpx.MockTransport(handler)
    with patch("surfacelens.discovery.recon.httpx.Client", lambda **kwargs: FakeClient(transport, **kwargs)), \
         patch("surfacelens.discovery.recon.crawl") as mock_crawl:
        _, metadata = recon("https://example.test", enable_crawler=False)

    mock_crawl.assert_not_called()
    assert metadata["link_text"] == ["Admissions"]
