"""
Playwright-based web crawler for dynamic endpoint discovery.

Crawls a target URL, intercepts network requests, and extracts API endpoints.
Handles JavaScript-rendered content and captures AJAX calls that static crawlers miss.
"""

import json
import sys
from urllib.parse import urljoin, urlparse

from playwright.sync_api import sync_playwright, Response

from surfacelens.models import Evidence, Finding, Source
from surfacelens.utils.paths import extract_version, normalize_path


def crawl(
    base_url: str,
    max_pages: int = 10,
    timeout: float = 30000,
    headless: bool = True,
    verify_ssl: bool = True,
    custom_headers: dict[str, str] | None = None,
) -> list[Finding]:
    """
    Crawl a web application and discover API endpoints.

    Args:
        base_url: Target URL to crawl (e.g., "http://localhost:8000")
        max_pages: Maximum number of pages to visit
        timeout: Page load timeout in milliseconds
        headless: Run browser in headless mode

    Returns:
        List of Finding objects for discovered endpoints
    """
    host = urlparse(base_url).netloc
    visited_urls = set()
    to_visit = [base_url]
    api_requests = {}  # path -> (method, status, content_type)

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=headless)
        context = browser.new_context(
            ignore_https_errors=not verify_ssl,
            extra_http_headers=custom_headers or {},
        )
        page = context.new_page()

        # Intercept all network requests
        def handle_response(response: Response):
            url = response.url
            parsed = urlparse(url)

            # Only track requests to the target host
            if parsed.netloc != host:
                return

            # Skip static assets (images, CSS, fonts, media, etc.)
            parsed_path_lower = parsed.path.lower()
            if any(parsed_path_lower.endswith(ext) for ext in [
                '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp', '.avif',
                '.css', '.js', '.woff', '.woff2', '.ttf', '.eot', '.otf', '.map',
                '.mp4', '.webm', '.mp3', '.pdf', '.zip', '.tar', '.gz'
            ]):
                return

            content_type = response.headers.get('content-type', '').lower()
            # Ignore static asset content types
            if any(content_type.startswith(prefix) for prefix in (
                'image/', 'video/', 'audio/', 'font/', 'text/css'
            )):
                return

            # Ignore HTML web pages (crawler visits pages to intercept fetch/XHR, pages themselves are not APIs)
            if 'text/html' in content_type:
                return

            method = response.request.method
            status = response.status

            # Normalize the path for consistent tracking
            path = normalize_path(parsed.path)

            # Store or update the request info
            key = (path, method)
            if key not in api_requests or status != 404:
                api_requests[key] = (status, content_type)

        page.on('response', handle_response)

        # Crawl pages
        while to_visit and len(visited_urls) < max_pages:
            current_url = to_visit.pop(0)

            if current_url in visited_urls:
                continue

            try:
                page.goto(current_url, timeout=timeout, wait_until='networkidle')
                visited_urls.add(current_url)

                # Wait for any late-executing JavaScript
                page.wait_for_timeout(2000)

                # Extract links from the page
                links = page.eval_on_selector_all(
                    'a[href]',
                    '(elements) => elements.map(e => e.href)'
                )

                # Add same-origin links to visit queue
                for link in links:
                    parsed_link = urlparse(link)
                    if parsed_link.netloc == host and link not in visited_urls:
                        to_visit.append(link)

                # Try to trigger AJAX by clicking buttons and interacting
                try:
                    buttons = page.query_selector_all('button, [role="button"], input[type="submit"]')
                    for i, button in enumerate(buttons[:5]):  # Limit to 5 per page
                        try:
                            button.click(timeout=2000)
                            page.wait_for_timeout(1000)  # Wait for potential AJAX
                        except:
                            pass  # Ignore click failures
                except:
                    pass  # Ignore interaction failures

                # Scroll to trigger lazy loading
                try:
                    page.evaluate('window.scrollTo(0, document.body.scrollHeight)')
                    page.wait_for_timeout(1000)
                except:
                    pass

            except Exception as e:
                # Page load failed, continue to next URL
                continue

        browser.close()

    # Convert collected API requests to Finding objects
    findings = []
    for (path, method), (status, content_type) in api_requests.items():
        # Skip 404s as per project rules
        if status == 404:
            continue

        findings.append(
            Finding(
                asset=host,
                host=host,
                path=path,
                method=method,
                source=Source.BROWSER,
                status=status,
                version=extract_version(path),
                evidence=[
                    Evidence(
                        source=Source.BROWSER,
                        detail=f"Playwright: {method} {path} -> {status}",
                        raw={
                            "content_type": content_type,
                            "discovered_by": "crawler",
                        },
                    )
                ],
            )
        )

    return findings


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"
    results = crawl(target)
    print(json.dumps([f.model_dump(mode="json") for f in results], indent=2))
