"""Unit tests for OpenAPI parser."""

from pathlib import Path

import pytest

from surfacelens.openapi import parse_openapi, is_documented


@pytest.fixture
def openapi_path():
    """Path to test OpenAPI spec."""
    return Path("test-environment/api-target/openapi.yaml")


def test_parse_returns_set(openapi_path):
    """Parser should return a set of tuples."""
    result = parse_openapi(openapi_path)
    assert isinstance(result, set)


def test_parse_finds_documented_endpoints(openapi_path):
    """Parser should find all documented endpoints from the spec."""
    documented = parse_openapi(openapi_path)

    # According to ground-truth.md, these are documented
    expected = {
        ("GET", "/api/users"),
        ("GET", "/api/users/{id}"),
        ("GET", "/api/orders"),
        ("POST", "/api/orders"),
        ("GET", "/api/products"),
        ("GET", "/api/reports"),
    }

    assert expected == documented


def test_methods_are_uppercase(openapi_path):
    """All methods should be normalized to uppercase."""
    documented = parse_openapi(openapi_path)

    for method, path in documented:
        assert method == method.upper()
        assert method in ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]


def test_paths_are_normalized(openapi_path):
    """Paths should be normalized (lowercase, no trailing slash)."""
    documented = parse_openapi(openapi_path)

    for method, path in documented:
        assert path == path.lower()
        assert not path.endswith('/') or path == '/'


def test_is_documented_function(openapi_path):
    """is_documented should correctly identify documented endpoints."""
    assert is_documented("GET", "/api/users", openapi_path) is True
    assert is_documented("POST", "/api/orders", openapi_path) is True
    assert is_documented("DELETE", "/api/users", openapi_path) is False
    assert is_documented("GET", "/api/internal/config", openapi_path) is False


def test_missing_file_returns_empty_set():
    """Parser should handle missing files gracefully."""
    result = parse_openapi("nonexistent.yaml")
    assert result == set()


def test_ground_truth_documented_endpoints(openapi_path):
    """Verify parser matches ground-truth.md expectations."""
    documented = parse_openapi(openapi_path)

    # From ground-truth.md: "In openapi.yaml? = yes"
    documented_in_spec = [
        ("GET", "/api/users"),
        ("GET", "/api/orders"),
        ("POST", "/api/orders"),
        ("GET", "/api/products"),
        ("GET", "/api/reports"),
    ]

    for method, path in documented_in_spec:
        assert (method, path) in documented, f"{method} {path} should be documented"

    # From ground-truth.md: "In openapi.yaml? = no"
    not_documented = [
        ("DELETE", "/api/users/{id}"),
        ("GET", "/api/v1/users"),
        ("GET", "/api/v1/orders"),
        ("GET", "/api/v2/users"),
        ("GET", "/api/internal/config"),
        ("GET", "/api/internal/metrics"),
        ("GET", "/api/admin/debug"),
        ("GET", "/api/mobile/profile"),
        ("GET", "/api/mobile/settings"),
        ("GET", "/health"),
    ]

    for method, path in not_documented:
        assert (method, path) not in documented, f"{method} {path} should NOT be documented"
