"""Passive-first reconnaissance for the first SurfaceLens scan phase."""

import json
import re
from urllib.parse import urljoin, urlsplit

import httpx

from surfacelens.discovery.crawler import crawl
from surfacelens.discovery.javascript.extractor import extract
from surfacelens.models import Evidence, Finding, Source
from surfacelens.utils.paths import extract_version, normalize_path

_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)
_SOURCE_MAP_RE = re.compile(r"sourceMappingURL=([^\s*]+)")
_LOC_RE = re.compile(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", re.IGNORECASE)
_SPEC_PATHS = (
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/docs",
    "/api-docs",
    "/wp-json",
)


def _finding(host: str, path: str, status: int | None, source: Source, detail: str, raw: dict | None = None) -> Finding:
    return Finding(
        asset=host,
        host=host,
        path=normalize_path(path),
        method="GET",
        source=source,
        status=status,
        version=extract_version(path),
        evidence=[Evidence(source=source, detail=detail, raw=raw or {})],
    )


def recon(
    base_url: str,
    timeout: float = 8.0,
    verify_ssl: bool = True,
    custom_headers: dict[str, str] | None = None,
    max_pages: int = 10,
    enable_js: bool = True,
    enable_crawler: bool = True,
    max_scripts: int = 10,
) -> tuple[list[Finding], dict]:
    """Run passive-ish recon without bundled-wordlist enumeration."""
    host = urlsplit(base_url).netloc
    findings: list[Finding] = []
    metadata = {
        "scripts": [],
        "sourcemaps": [],
        "sitemap_paths": [],
        "spec_candidates": [],
        "json_keys": [],
        "js_paths": [],
        "page_title": None,
        "link_text": [],
        "errors": [],
    }
    headers = custom_headers or {}
    probe_timeout = min(timeout, 5.0)

    with httpx.Client(
        base_url=base_url,
        timeout=probe_timeout,
        follow_redirects=False,
        verify=verify_ssl,
        headers=headers,
    ) as client:
        try:
            homepage = client.get("/")
            if homepage.status_code != 404:
                findings.append(_finding(
                    host,
                    "/",
                    homepage.status_code,
                    Source.HTTP,
                    f"Recon homepage GET / -> {homepage.status_code}",
                    {"content_type": homepage.headers.get("content-type", ""), "title": _page_title(homepage.text)},
                ))
            html = homepage.text
            metadata["page_title"] = _page_title(html)
            metadata["link_text"] = _link_texts(html)
        except httpx.HTTPError:
            # A target that cannot serve its homepage must not look like an
            # empty, successfully-reconnoitered surface.
            raise

        if enable_js:
            script_count = 0
            for src in _SCRIPT_SRC_RE.findall(html):
                if script_count >= max_scripts:
                    break
                script_url = urljoin(base_url, src)
                parsed = urlsplit(script_url)
                if parsed.netloc != host or not parsed.path.endswith(".js"):
                    continue
                script_count += 1
                metadata["scripts"].append(script_url)
                try:
                    script = client.get(script_url)
                    if script.status_code == 200:
                        script_findings = extract(script.text, host=host, asset=host, js_url=script_url)
                        findings.extend(script_findings)
                        metadata.setdefault("js_paths", []).extend(f.path for f in script_findings if f.path)
                        source_map = _SOURCE_MAP_RE.search(script.text)
                        if source_map:
                            map_url = urljoin(script_url, source_map.group(1))
                            map_response = client.get(map_url)
                            if map_response.status_code == 200:
                                metadata["sourcemaps"].append(map_url)
                except httpx.HTTPError as exc:
                    metadata["errors"].append(f"script {script_url}: {exc}")

        for metadata_path in ("/robots.txt", "/sitemap.xml", "/sitemap_index.xml"):
            try:
                response = client.get(metadata_path)
                if response.status_code == 404:
                    continue
                _record_json_keys(metadata, response)
                findings.append(_finding(
                    host, metadata_path, response.status_code, Source.HTTP,
                    f"Recon metadata GET {metadata_path} -> {response.status_code}",
                    {"content_type": response.headers.get("content-type", "")},
                ))
                if metadata_path.startswith("/sitemap") and response.status_code == 200:
                    for url in _LOC_RE.findall(response.text):
                        parsed = urlsplit(url)
                        if parsed.netloc == host:
                            path = normalize_path(parsed.path)
                            path_lower = path.lower()
                            if not path_lower.endswith((".xml", ".gz")):
                                metadata["sitemap_paths"].append(path)
                            # Only record sitemap entries that look like APIs, never static files
                            if not any(path_lower.endswith(ext) for ext in (
                                ".webp", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
                                ".css", ".js", ".pdf", ".xml", ".txt"
                            )):
                                if any(prefix in path_lower for prefix in ("/api/", "/v1/", "/v2/", "/graphql", "/wp-json/")):
                                    findings.append(_finding(host, path, None, Source.HTTP, f"Sitemap API entry: {path}"))
            except httpx.HTTPError as exc:
                metadata["errors"].append(f"{metadata_path}: {exc}")

        for spec_path in _SPEC_PATHS:
            try:
                response = client.get(spec_path)
                if response.status_code != 404:
                    metadata["spec_candidates"].append({"path": spec_path, "status": response.status_code})
                    findings.append(_finding(
                        host, spec_path, response.status_code, Source.OPENAPI,
                        f"Recon spec candidate GET {spec_path} -> {response.status_code}",
                        {"content_type": response.headers.get("content-type", "")},
                    ))
            except httpx.HTTPError as exc:
                metadata["errors"].append(f"{spec_path}: {exc}")

    if enable_crawler:
        try:
            findings.extend(crawl(
                base_url,
                max_pages=max_pages,
                verify_ssl=verify_ssl,
                custom_headers=headers,
            ))
        except Exception as exc:
            metadata["errors"].append(f"crawler: {exc}")

    metadata["spec_detected"] = bool(metadata["spec_candidates"])
    return findings, metadata


def _page_title(html: str) -> str | None:
    match = re.search(r"<title[^>]*>\s*(.*?)\s*</title>", html, re.IGNORECASE | re.DOTALL)
    return re.sub(r"\s+", " ", match.group(1)).strip() if match else None


def _link_texts(html: str) -> list[str]:
    """Return short visible text labels from homepage links without embedded HTML tags."""
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in re.findall(r"<a\b[^>]*>(.*?)</a>", html, re.IGNORECASE | re.DOTALL):
        text = re.sub(r"<[^>]+>", " ", raw)
        text = re.sub(r"\s+", " ", text).strip()
        if not text or len(text) > 40 or len(text.split()) > 4:
            continue
        key = text.lower()
        if key not in seen:
            seen.add(key)
            cleaned.append(text)
        if len(cleaned) >= 40:
            break
    return cleaned


def _json_keys(value: object) -> list[str]:
    """Collect object keys recursively from a decoded JSON value."""
    keys: list[str] = []
    if isinstance(value, dict):
        for key, child in value.items():
            keys.append(str(key))
            keys.extend(_json_keys(child))
    elif isinstance(value, list):
        for child in value:
            keys.extend(_json_keys(child))
    return keys


def _record_json_keys(metadata: dict, response: httpx.Response) -> None:
    if "json" not in response.headers.get("content-type", "").lower():
        return
    try:
        metadata["json_keys"].extend(_json_keys(response.json()))
    except (ValueError, TypeError):
        return
