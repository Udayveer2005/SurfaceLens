"""Review-stage wordlist validation, merging, and request estimates."""

import re
from typing import Literal

from surfacelens.discovery.http.wordlist import API_WORDLIST

MAX_WORDLIST_BYTES = 2 * 1024 * 1024
MAX_WORDLIST_LINES = 50_000
BundledListName = Literal["small", "api"]

SMALL_WORDLIST = [
    "/health",
    "/healthz",
    "/ready",
    "/status",
    "/api",
    "/api/users",
    "/api/orders",
    "/api/products",
    "/api/reports",
    "/api/v1",
    "/api/v1/users",
    "/api/v1/orders",
    "/api/v2/users",
    "/api/internal/config",
    "/api/internal/metrics",
    "/api/admin/debug",
    "/api/auth",
    "/api/login",
    "/api/me",
    "/api/config",
    "/api/admin",
    "/api/internal",
    "/api/graphql",
    "/graphql",
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/robots.txt",
    "/sitemap.xml",
]


def clean_wordlist(content: str, filename: str | None = None) -> list[str]:
    """Validate and clean uploaded newline-delimited candidates."""
    if filename and not filename.lower().endswith(".txt"):
        raise ValueError("Wordlist upload must be a .txt file")
    if len(content.encode("utf-8")) > MAX_WORDLIST_BYTES:
        raise ValueError("Wordlist upload exceeds the 2 MB limit")

    lines = content.splitlines()
    if len(lines) > MAX_WORDLIST_LINES:
        raise ValueError("Wordlist upload exceeds the 50,000 line limit")

    cleaned: list[str] = []
    seen: set[str] = set()
    for line in lines:
        line = re.sub(r"[\x00-\x1f\x7f]", "", line)
        line = line.split("#", 1)[0].strip().lower()
        if line and line not in seen:
            seen.add(line)
            cleaned.append(line)
    return cleaned


def bundled_wordlist(name: BundledListName) -> list[str]:
    if name == "small":
        return list(dict.fromkeys(SMALL_WORDLIST))
    if name == "api":
        return list(dict.fromkeys(API_WORDLIST))
    raise ValueError("Bundled list must be 'small' or 'api'")


def merge_wordlist(
    bundled: BundledListName,
    approved_keywords: list[str],
    uploaded: list[str],
) -> list[str]:
    """Merge candidates in stable order and remove duplicates.

    Always includes SMALL_WORDLIST as a baseline regardless of bundled list
    selection, so critical paths like /api/v1/*, /api/internal/* are tested.
    """
    # Always include the small baseline, then the selected bundled list, then user input
    baseline = list(SMALL_WORDLIST)
    selected = bundled_wordlist(bundled)
    candidates = baseline + selected + approved_keywords + uploaded
    merged: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        normalized = re.sub(r"[\x00-\x1f\x7f]", "", candidate).strip().lower()
        if normalized and normalized not in seen:
            seen.add(normalized)
            merged.append(normalized)
    return merged


def build_deep_wordlist(
    merged: list[str],
    discovered_paths: list[str],
    spec_paths: list[str] | None = None,
) -> list[str]:
    """Expand reviewed candidates with path, version, parent, and suffix variants.

    Priority order (front of list = tested first within max_requests):
    1. Spec-documented paths — verify what's supposed to be live
    2. JS-discovered full paths — verify or prune dead references
    3. Expanded keyword variants — explore the unknown
    """
    suffixes = ("me", "all", "count", "export", "admin", "debug", "internal")
    # Filter out static files, images, stylesheets from discovered paths
    clean_discovered = [
        p for p in discovered_paths
        if not any(p.lower().split("?")[0].endswith(ext) for ext in (
            ".webp", ".avif", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
            ".css", ".js", ".map", ".woff", ".woff2", ".ttf", ".pdf", ".xml", ".html", ".htm"
        ))
    ]

    # Build priority paths that go at the front of the list
    priority: list[str] = []
    if spec_paths:
        for p in spec_paths:
            priority.append(p)
            # If path has parameters like {id} or {user_id}, also test a concrete parameter sample
            if "{" in p:
                concrete = re.sub(r"\{[^}]+\}", "1", p)
                priority.append(concrete)
    priority.extend(clean_discovered)

    seeds = list(merged) + clean_discovered
    expanded: list[str] = []
    for seed in seeds:
        value = re.sub(r"[\x00-\x1f\x7f]", "", seed).strip().lower()
        if not value:
            continue
        path = value if value.startswith("/") else f"/{value}"
        parts = [part for part in path.split("/") if part]
        if not parts:
            continue
        base = "/" + "/".join(parts)
        variants = {
            base,
            "/api/" + "/".join(parts),
            "/api/v1/" + "/".join(parts),
            "/api/v2/" + "/".join(parts),
        }
        for index in range(1, len(parts)):
            variants.add("/" + "/".join(parts[:index]))
        for suffix in suffixes:
            variants.add(base.rstrip("/") + "/" + suffix)
            if len(parts) >= 2 and parts[0] == "api" and parts[1].startswith("v"):
                variants.add(base.rstrip("/") + "/" + suffix)
        expanded.extend(variants)

    # Deduplicate: priority paths first, then expanded
    result: list[str] = []
    seen: set[str] = set()
    for candidate in priority + expanded:
        if candidate not in seen:
            seen.add(candidate)
            result.append(candidate)
    return result


def estimate_scan(candidate_count: int, delay: float) -> dict:
    """Estimate one request per merged candidate for the review preview."""
    seconds = max(0.0, candidate_count * delay)
    return {
        "candidate_count": candidate_count,
        "estimated_requests": candidate_count,
        "estimated_seconds": round(seconds, 2),
        "estimated_time": _format_duration(seconds),
    }


def _format_duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, remainder = divmod(round(seconds), 60)
    if minutes < 60:
        return f"{minutes}m {remainder}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m"
