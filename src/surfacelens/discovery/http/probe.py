"""
HTTP probe for SurfaceLens.

Systematically requests a list of paths against a target host, recording
live endpoints as Finding objects. Designed for real-world use:

  - Uses a large real-world wordlist (wordlist.py) instead of a tiny fixed set.
  - Auto-discovers paths from robots.txt and sitemap.xml before probing.
  - Collects response headers (Server, X-Powered-By, CORS, rate-limit, etc.)
    as evidence on every finding.
  - Records redirect Location headers as evidence.
  - Handles SSL errors gracefully (retries with verify=False and notes it).
  - Supports a politeness delay between requests.
  - Keeps 401/403; skips 404 (project rule).
  - Skips HTML responses (SPA fallback / static pages, not APIs).
"""

import json
import re
import sys
import time
from urllib.parse import urlsplit

import httpx

from surfacelens.models import Evidence, Finding, Source
from surfacelens.utils.paths import extract_version, normalize_path
from surfacelens.discovery.http.wordlist import API_WORDLIST

# Headers worth recording as evidence — reveals tech stack and shadow context.
_INTERESTING_HEADERS = {
    "server",
    "x-powered-by",
    "x-api-version",
    "x-backend-server",
    "x-upstream",
    "x-runtime",
    "x-request-id",
    "www-authenticate",
    "access-control-allow-origin",
    "access-control-allow-methods",
}
_RATELIMIT_PREFIX = "x-ratelimit-"
_REDIRECT_STATUSES = {301, 302, 307, 308}

# Regex for extracting paths from robots.txt Disallow/Allow lines.
_ROBOTS_PATH_RE = re.compile(r"^(?:Disallow|Allow):\s*(/[^\s#]*)", re.MULTILINE | re.IGNORECASE)

# Regex for extracting <loc>...</loc> from sitemap XML.
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", re.IGNORECASE)

def _collect_interesting_headers(headers: httpx.Headers) -> dict:
    """Return a dict of headers that reveal tech stack or shadow API signals."""
    result = {}
    for name, value in headers.items():
        lower = name.lower()
        if lower in _INTERESTING_HEADERS or lower.startswith(_RATELIMIT_PREFIX):
            result[lower] = value
    return result


def _header_value(headers: httpx.Headers, name: str, default: str = "") -> str:
    """Read a response header case-insensitively from any mapping."""
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return default


def _parse_robots_txt(content: str) -> list[str]:
    """Extract normalized paths from robots.txt Disallow and Allow rules."""
    seen: set[str] = set()
    paths: list[str] = []
    for path in _ROBOTS_PATH_RE.findall(content):
        if "*" in path or "?" in path:
            continue
        normalized = normalize_path(path)
        if normalized not in seen:
            seen.add(normalized)
            paths.append(normalized)
    return paths


def _fetch_robots_paths(client: httpx.Client) -> list[str]:
    """Fetch /robots.txt and return all Disallow/Allow paths found."""
    try:
        response = client.get("/robots.txt")
        if response.status_code == 200:
            return _parse_robots_txt(response.text)
    except httpx.HTTPError:
        raise
    return []


def _parse_sitemap_xml(content: str, base_url: str | None = None) -> list[str]:
    """Extract normalized same-origin paths from sitemap XML."""
    expected_host = urlsplit(base_url).netloc if base_url else None
    seen: set[str] = set()
    paths: list[str] = []
    for url in _SITEMAP_LOC_RE.findall(content):
        parsed = urlsplit(url)
        if expected_host and parsed.netloc != expected_host:
            continue
        path = normalize_path(parsed.path)
        if path not in seen:
            seen.add(path)
            paths.append(path)
    return paths


def _fetch_sitemap_paths(client: httpx.Client, base_url: str) -> list[str]:
    """Fetch sitemap.xml (and sitemap_index.xml) and extract URL paths."""
    paths: list[str] = []
    seen: set[str] = set()

    for sitemap_path in ("/sitemap.xml", "/sitemap_index.xml"):
        try:
            response = client.get(sitemap_path)
        except httpx.HTTPError:
            continue
        if response.status_code != 200:
            continue
        content = response.text if isinstance(response.text, str) else ""
        for path in _parse_sitemap_xml(content, base_url):
            if path not in seen:
                seen.add(path)
                paths.append(path)

    return paths


def _try_request(client: httpx.Client, path: str, timeout: float) -> httpx.Response:
    """GET a path and let request failures propagate to the caller."""
    return client.get(path, timeout=timeout)


def probe(
    base_url: str,
    paths: list[str] | None = None,
    timeout: float = 8.0,
    delay: float = 0.1,
    verify_ssl: bool = True,
    custom_headers: dict | None = None,
) -> list[Finding]:
    """
    Probe a target URL for live API endpoints.

    Args:
        base_url:       Root URL of the target (e.g. "https://api.example.com").
        paths:          Explicit list of paths to probe.  When omitted the real-world
                        wordlist is used, extended by paths found in robots.txt and sitemap.
        timeout:        Per-request timeout in seconds.
        delay:          Seconds to sleep between requests (politeness / rate limit avoidance).
        verify_ssl:     Whether to verify TLS certificates.  Set False for self-signed certs.
        custom_headers: Extra headers to send with every request (e.g. Authorization).

    Returns:
        List of Finding objects for every non-404 response.
    """
    host = urlsplit(base_url).netloc
    findings: list[Finding] = []
    ssl_warning_attached = False

    client_kwargs: dict = {
        "base_url": base_url,
        "timeout": timeout,
        "follow_redirects": False,
        "verify": verify_ssl,
        "headers": custom_headers or {},
    }

    def _make_client(verify: bool) -> httpx.Client:
        kw = dict(client_kwargs)
        kw["verify"] = verify
        return httpx.Client(**kw)

    ssl_fallback_done = False
    client = _make_client(verify_ssl)
    try:
        # --- Auto-discovery phase -------------------------------------------
        # Metadata discovery extends the default wordlist. An explicit path
        # list is an override for focused scans and test isolation.
        extra_paths: list[str] = []
        if paths is None:
            try:
                extra_paths.extend(_fetch_robots_paths(client))
                extra_paths.extend(_fetch_sitemap_paths(client, base_url))
            except httpx.HTTPError:
                # Metadata is optional; the main probe still records endpoint
                # request failures rather than treating a target as empty.
                pass

        # Build final deduped path list.
        base_paths = paths if paths is not None else API_WORDLIST
        seen_paths: set[str] = set()
        probe_paths: list[str] = []
        for p in list(base_paths) + extra_paths:
            n = normalize_path(p)
            if n not in seen_paths:
                seen_paths.add(n)
                probe_paths.append(p)

        # --- Probing phase ---------------------------------------------------
        for p in probe_paths:
            if delay > 0:
                time.sleep(delay)

            try:
                response = _try_request(client, p, timeout)
            except httpx.ConnectError as error:
                if verify_ssl and not ssl_fallback_done:
                    try:
                        client.close()
                        client = _make_client(False)
                        response = _try_request(client, p, timeout)
                        ssl_fallback_done = True
                    except httpx.HTTPError:
                        raise error
                else:
                    # A down target must not look like an empty surface. Let
                    # the caller mark the scan failed rather than inventing endpoints.
                    raise
            except (httpx.TimeoutException, httpx.TransportError):
                # A down target must not look like an empty surface. Let the
                # caller mark the scan failed rather than inventing endpoints.
                raise

            status = response.status_code

            # 404 = definitely nothing here.
            if status == 404:
                continue

            # HTML responses are SPA fallbacks or static pages, not APIs.
            # Keep protected responses and redirects because both are evidence.
            content_type = _header_value(response.headers, "content-type").lower()
            if "text/html" in content_type and status not in (301, 302, 307, 308, 401, 403):
                continue

            path = normalize_path(p)

            # --- Build rich evidence ----------------------------------------
            interesting = _collect_interesting_headers(response.headers)
            raw: dict = {"content_type": _header_value(response.headers, "content-type"), "headers": interesting}

            detail_parts = [f"GET {path} -> {status}"]

            # Redirect evidence.
            if status in _REDIRECT_STATUSES:
                location = _header_value(response.headers, "location")
                if location:
                    raw["redirect_location"] = location
                    detail_parts.append(f"redirects to {location}")

            # SSL verification note.
            if (not verify_ssl or ssl_fallback_done) and not ssl_warning_attached:
                raw["ssl_warning"] = "TLS certificate verification disabled — cert may be self-signed or expired"
                ssl_warning_attached = True

            # Tech stack hints.
            if interesting:
                stack_hints = [f"{k}: {v}" for k, v in list(interesting.items())[:3]]
                detail_parts.append("headers: " + "; ".join(stack_hints))

            findings.append(
                Finding(
                    asset=host,
                    host=host,
                    path=path,
                    method="GET",
                    source=Source.HTTP,
                    status=status,
                    version=extract_version(path),
                    evidence=[
                        Evidence(
                            source=Source.HTTP,
                            detail=" | ".join(detail_parts),
                            raw=raw,
                        )
                    ],
                )
            )
    finally:
        client.close()

    return findings


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"
    results = probe(target)
    print(json.dumps([f.model_dump(mode="json") for f in results], indent=2))
