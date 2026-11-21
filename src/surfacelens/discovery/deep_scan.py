"""Bounded Phase 2 HTTP enumeration with catch-all and backoff handling."""

import random
import time
from collections.abc import Callable, Iterable
from urllib.parse import urlsplit

import httpx

from surfacelens.models import Evidence, Finding, Source
from surfacelens.utils.paths import extract_version, normalize_path

TERMINAL_STATUSES = {429, 503}
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def _finding(host: str, path: str, method: str, status: int, detail: str, raw: dict) -> Finding:
    return Finding(
        asset=host,
        host=host,
        path=normalize_path(path),
        method=method,
        source=Source.ENUMERATION,
        status=status,
        version=extract_version(path),
        evidence=[Evidence(source=Source.ENUMERATION, detail=detail, raw=raw)],
    )


def _baseline(client: httpx.Client, directory: str, timeout: float) -> set[int]:
    statuses: set[int] = set()
    marker = random.randint(1_000_000, 9_999_999)
    for index in range(3):
        response = client.get(f"{directory.rstrip('/')}/.surfacelens-{marker}-{index}", timeout=timeout)
        statuses.add(response.status_code)
    return statuses


def deep_scan(
    base_url: str,
    paths: Iterable[str],
    timeout: float = 8.0,
    delay: float = 0.5,
    verify_ssl: bool = True,
    custom_headers: dict[str, str] | None = None,
    concurrency: int = 5,
    max_requests: int = 5000,
    stop_requested: Callable[[], bool] | None = None,
    progress: Callable[[int, int], None] | None = None,
) -> tuple[list[Finding], dict]:
    """Enumerate reviewed paths conservatively and return findings plus telemetry."""
    del concurrency  # Requests remain serial to enforce the configured delay and backoff.
    host = urlsplit(base_url).netloc
    candidates = list(dict.fromkeys(normalize_path(path) for path in paths))[:max_requests]
    findings: list[Finding] = []
    request_count = 0
    skipped_catch_all: set[str] = set()
    stopped = False
    terminal_status: int | None = None

    with httpx.Client(
        base_url=base_url,
        timeout=timeout,
        follow_redirects=False,
        verify=verify_ssl,
        headers=custom_headers or {},
    ) as client:
        baselines: dict[str, set[int]] = {}
        total_candidates = len(candidates)
        for idx, path in enumerate(candidates, 1):
            if stop_requested and stop_requested():
                stopped = True
                break
            directory = "/" + path.strip("/").split("/")[0] if path.strip("/") else "/"
            if directory not in baselines:
                baselines[directory] = _baseline(client, directory, timeout)
                request_count += 3
            if request_count >= max_requests and len(baselines) > 1:
                break
            if baselines[directory] == {200} or (baselines[directory] and 200 in baselines[directory] and 404 not in baselines[directory]):
                skipped_catch_all.add(directory)
                continue

            response = client.get(path, timeout=timeout)
            request_count += 1
            status = response.status_code
            if status in TERMINAL_STATUSES:
                terminal_status = status
                retry_after = response.headers.get("retry-after")
                if retry_after and retry_after.isdigit():
                    time.sleep(min(float(retry_after), 5.0))
                break
            if status in baselines[directory] or status == 404:
                continue

            content_type = response.headers.get("content-type", "")
            content_type_lower = content_type.lower()
            # Skip media, binary, stylesheets, and HTML web pages (not APIs)
            if any(content_type_lower.startswith(prefix) for prefix in (
                "image/", "video/", "audio/", "font/", "text/css"
            )):
                continue
            if "text/html" in content_type_lower and path != "/":
                continue
            if any(path.lower().endswith(ext) for ext in (
                ".webp", ".avif", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
                ".css", ".js", ".map", ".woff", ".woff2", ".ttf", ".pdf"
            )):
                continue

            raw = {"content_type": content_type}
            allow = response.headers.get("allow")
            if allow:
                raw["allow"] = allow
            if status in REDIRECT_STATUSES:
                raw["redirect_location"] = response.headers.get("location", "")
            findings.append(_finding(
                host,
                path,
                "GET",
                status,
                f"Deep enumeration GET {path} -> {status}",
                raw,
            ))
            if status == 405 and allow:
                for method in ("HEAD", "OPTIONS"):
                    if method not in {item.strip().upper() for item in allow.split(",")} or request_count >= max_requests:
                        continue
                    method_response = client.request(method, path, timeout=timeout)
                    request_count += 1
                    if method_response.status_code in TERMINAL_STATUSES:
                        terminal_status = method_response.status_code
                        break
                    if method_response.status_code not in baselines and method_response.status_code != 404:
                        findings.append(_finding(
                            host, path, method, method_response.status_code,
                            f"Deep enumeration {method} {path} -> {method_response.status_code}",
                            {"allow": allow},
                        ))
            if delay > 0:
                time.sleep(delay)
            if progress:
                progress(idx, total_candidates)

        if progress and not stopped:
            progress(total_candidates, total_candidates)

    return findings, {
        "requested": request_count,
        "candidate_count": len(candidates),
        "stopped": stopped,
        "terminal_status": terminal_status,
        "catch_all_directories": sorted(skipped_catch_all),
        "max_requests": max_requests,
    }
