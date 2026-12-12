"""Bounded Phase 2 HTTP enumeration with catch-all, concurrency, and backoff handling."""

from concurrent.futures import ThreadPoolExecutor
import random
import threading
import time
from collections.abc import Callable, Iterable
from urllib.parse import urlsplit

import httpx

from surfacelens.models import Evidence, Finding, Source
from surfacelens.utils.paths import extract_version, normalize_path

TERMINAL_STATUSES = {429, 503}
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_SKIP_EXTENSIONS = (
    ".webp", ".avif", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".css", ".js", ".map", ".woff", ".woff2", ".ttf", ".pdf",
)
_SKIP_CT_PREFIXES = ("image/", "video/", "audio/", "font/", "text/css")
_HTML_BAILOUT_THRESHOLD = 20
_WAF_403_BAILOUT_THRESHOLD = 10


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
    for index in range(2):
        try:
            response = client.get(f"{directory.rstrip('/')}/.surfacelens-{marker}-{index}", timeout=timeout)
            statuses.add(response.status_code)
        except httpx.HTTPError:
            break
    return statuses


def _is_waf_block(status: int, content_type: str, headers: httpx.Headers) -> bool:
    if status != 403:
        return False
    server = headers.get("server", "").lower()
    if "cloudflare" in server or "akamai" in server or "imperva" in server or "cf-ray" in headers:
        return True
    return "text/html" in content_type


def _probe_candidate(
    client: httpx.Client,
    host: str,
    path: str,
    baseline: set[int],
    timeout: float,
    max_requests: int,
    counter_lock: threading.Lock,
    request_counter: list[int],
) -> dict:
    """Probe a single path and return findings plus classification signals."""
    outcome: dict = {
        "findings": [],
        "terminal_status": None,
        "retry_after": 0.0,
        "html_skipped": False,
        "waf_blocked": False,
    }
    try:
        response = client.get(path, timeout=timeout)
    except httpx.HTTPError:
        with counter_lock:
            request_counter[0] += 1
        return outcome

    with counter_lock:
        request_counter[0] += 1

    status = response.status_code
    if status in TERMINAL_STATUSES:
        outcome["terminal_status"] = status
        retry_after = response.headers.get("retry-after")
        if retry_after and retry_after.isdigit():
            outcome["retry_after"] = min(float(retry_after), 5.0)
        return outcome

    if status in baseline or status == 404:
        return outcome

    content_type = response.headers.get("content-type", "")
    content_type_lower = content_type.lower()

    if _is_waf_block(status, content_type_lower, response.headers):
        outcome["waf_blocked"] = True
        return outcome

    if any(content_type_lower.startswith(prefix) for prefix in _SKIP_CT_PREFIXES):
        return outcome
    if "text/html" in content_type_lower and path != "/":
        outcome["html_skipped"] = True
        return outcome
    if any(path.lower().endswith(ext) for ext in _SKIP_EXTENSIONS):
        return outcome

    raw = {"content_type": content_type}
    allow = response.headers.get("allow")
    if allow:
        raw["allow"] = allow
    if status in REDIRECT_STATUSES:
        raw["redirect_location"] = response.headers.get("location", "")

    outcome["findings"].append(_finding(
        host,
        path,
        "GET",
        status,
        f"Deep enumeration GET {path} -> {status}",
        raw,
    ))

    if status == 405 and allow:
        for method in ("HEAD", "OPTIONS"):
            with counter_lock:
                can_probe = request_counter[0] < max_requests
            if method not in {item.strip().upper() for item in allow.split(",")} or not can_probe:
                continue
            try:
                method_response = client.request(method, path, timeout=timeout)
            except httpx.HTTPError:
                continue
            with counter_lock:
                request_counter[0] += 1
            if method_response.status_code in TERMINAL_STATUSES:
                outcome["terminal_status"] = method_response.status_code
                break
            if method_response.status_code not in baseline and method_response.status_code != 404:
                outcome["findings"].append(_finding(
                    host, path, method, method_response.status_code,
                    f"Deep enumeration {method} {path} -> {method_response.status_code}",
                    {"allow": allow},
                ))

    return outcome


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
    """Enumerate reviewed paths with bounded concurrency, catch-all detection, and early HTML/WAF bailout."""
    host = urlsplit(base_url).netloc
    candidates = list(dict.fromkeys(normalize_path(path) for path in paths))[:max_requests]
    findings: list[Finding] = []
    skipped_catch_all: set[str] = set()
    stopped = False
    terminal_status: int | None = None
    bailout_reason: str | None = None

    effective_timeout = min(timeout, 5.0)
    effective_concurrency = max(1, min(concurrency, 5))
    counter_lock = threading.Lock()
    request_counter = [0]

    html_skips = 0
    consecutive_waf_403 = 0
    processed = 0
    total_candidates = len(candidates)

    with httpx.Client(
        base_url=base_url,
        timeout=effective_timeout,
        follow_redirects=False,
        verify=verify_ssl,
        headers=custom_headers or {},
    ) as client:
        baselines: dict[str, set[int]] = {}

        def prepare_path(path: str) -> tuple[bool, set[int]]:
            parts = [part for part in path.strip("/").split("/") if part]
            directory = f"/{parts[0]}" if len(parts) > 1 else "/"
            if directory not in baselines:
                baselines[directory] = _baseline(client, directory, effective_timeout)
                with counter_lock:
                    request_counter[0] += 2
            bl = baselines[directory]
            if bl == {200} or (bl and 200 in bl and 404 not in bl):
                skipped_catch_all.add(directory)
                return False, bl
            return True, bl

        def handle_outcome(outcome: dict) -> bool:
            nonlocal terminal_status, html_skips, consecutive_waf_403, bailout_reason
            if outcome["terminal_status"] is not None:
                terminal_status = outcome["terminal_status"]
                if outcome["retry_after"] > 0:
                    time.sleep(outcome["retry_after"])
                return False
            if outcome["waf_blocked"]:
                consecutive_waf_403 += 1
            else:
                consecutive_waf_403 = 0
            if outcome["html_skipped"]:
                html_skips += 1
            if outcome["findings"]:
                findings.extend(outcome["findings"])

            if consecutive_waf_403 >= _WAF_403_BAILOUT_THRESHOLD:
                bailout_reason = "Target returned repeated WAF/403 blocks; stopped deep enumeration early."
                return False
            if html_skips >= _HTML_BAILOUT_THRESHOLD and not findings:
                bailout_reason = "Target appears to be an HTML website with no API hits; stopped deep enumeration early."
                return False
            return True

        # Run candidate #1 first as a single-request circuit breaker before waving concurrently,
        # and chunk remaining paths into small waves of size `effective_concurrency`.
        index = 0
        while index < total_candidates:
            if stop_requested and stop_requested():
                stopped = True
                break
            with counter_lock:
                if request_counter[0] >= max_requests and len(baselines) > 1:
                    break

            wave_size = 1 if index == 0 else effective_concurrency
            wave_paths = candidates[index:index + wave_size]
            index += len(wave_paths)

            active_tasks: list[tuple[str, set[int]]] = []
            for p in wave_paths:
                if stop_requested and stop_requested():
                    stopped = True
                    break
                should_probe, bl = prepare_path(p)
                if should_probe:
                    active_tasks.append((p, bl))
                else:
                    processed += 1
                    if progress:
                        progress(processed, total_candidates)

            if stopped:
                break

            if active_tasks:
                if len(active_tasks) == 1 or effective_concurrency == 1:
                    outcomes = [
                        _probe_candidate(client, host, p, bl, effective_timeout, max_requests, counter_lock, request_counter)
                        for p, bl in active_tasks
                    ]
                else:
                    with ThreadPoolExecutor(max_workers=effective_concurrency) as pool:
                        futures = [
                            pool.submit(
                                _probe_candidate,
                                client,
                                host,
                                p,
                                bl,
                                effective_timeout,
                                max_requests,
                                counter_lock,
                                request_counter,
                            )
                            for p, bl in active_tasks
                        ]
                        outcomes = [fut.result() for fut in futures]

                should_continue = True
                for outcome in outcomes:
                    processed += 1
                    if not handle_outcome(outcome):
                        should_continue = False
                        break

                if progress:
                    progress(processed, total_candidates)

                if not should_continue:
                    break

                if delay > 0 and index < total_candidates:
                    time.sleep(delay)

        if progress and not stopped and bailout_reason is None and terminal_status is None:
            progress(total_candidates, total_candidates)

    return findings, {
        "requested": request_counter[0],
        "candidate_count": total_candidates,
        "stopped": stopped,
        "terminal_status": terminal_status,
        "bailout_reason": bailout_reason,
        "catch_all_directories": sorted(skipped_catch_all),
        "max_requests": max_requests,
    }
