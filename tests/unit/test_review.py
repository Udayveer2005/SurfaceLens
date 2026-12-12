"""Tests for Stage 3 review wordlist handling."""

import pytest

from surfacelens.backend.review import (
    MAX_WORDLIST_BYTES,
    MAX_WORDLIST_LINES,
    build_deep_wordlist,
    clean_wordlist,
    estimate_scan,
    merge_wordlist,
)


def test_clean_wordlist_strips_comments_controls_and_duplicates():
    content = "/api/users # common\n\x00/API/USERS\n/api/orders\n\n"
    assert clean_wordlist(content, "candidates.txt") == ["/api/users", "/api/orders"]


def test_clean_wordlist_rejects_wrong_extension():
    with pytest.raises(ValueError, match=".txt"):
        clean_wordlist("/api/users", "candidates.csv")


def test_clean_wordlist_enforces_byte_limit():
    with pytest.raises(ValueError, match="2 MB"):
        clean_wordlist("x" * (MAX_WORDLIST_BYTES + 1), "candidates.txt")


def test_clean_wordlist_enforces_line_limit():
    with pytest.raises(ValueError, match="50,000"):
        clean_wordlist("/x\n" * (MAX_WORDLIST_LINES + 1), "candidates.txt")


def test_merge_wordlist_is_stable_and_deduplicated():
    merged = merge_wordlist("small", ["/api/users", "/api/custom"], ["/API/USERS", "/api/upload"])
    assert merged[:2] == ["/health", "/healthz"]
    assert merged.count("/api/users") == 1
    assert merged[-1] == "/api/upload"


def test_build_deep_wordlist_adds_mutations():
    wordlist = build_deep_wordlist(["/users"], ["/api/v2/orders"])
    assert "/users" in wordlist
    assert "/api/users" in wordlist
    assert "/api/v1/users" in wordlist
    assert "/api/v2/orders/export" in wordlist
    assert "/api/v2" in wordlist


def test_build_deep_wordlist_prioritizes_direct_paths_and_skips_utility_mutations():
    wordlist = build_deep_wordlist(["/health", "/robots.txt", "/api/users", "/wp-json"], [])
    assert "/wp-json" in wordlist
    # Direct API paths must come before any suffix mutations
    assert wordlist.index("/wp-json") < wordlist.index("/api/users/export")
    assert "/health/debug" not in wordlist
    assert "/robots.txt/admin" not in wordlist


def test_estimate_scan_uses_delay():
    assert estimate_scan(10, 0.5) == {
        "candidate_count": 10,
        "estimated_requests": 10,
        "estimated_seconds": 5.0,
        "estimated_time": "5.0s",
    }
