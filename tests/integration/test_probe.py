import httpx
import pytest

from surfacelens.discovery.http.probe import probe

BASE = "http://localhost:8000"


@pytest.fixture(scope="module")
def results():
    try:
        return {f.path: f for f in probe(BASE)}
    except httpx.HTTPError:
        pytest.skip("test target not running on localhost:8000")


def test_finds_live_endpoints(results):
    expected = {
        "/api/users", "/api/orders", "/api/products",
        "/api/v1/users", "/api/v1/orders", "/api/v2/users",
        "/api/internal/config", "/api/internal/metrics",
        "/api/mobile/profile", "/api/mobile/settings", "/health",
    }
    assert expected <= set(results)


def test_keeps_protected_endpoint(results):
    assert results["/api/admin/debug"].status == 401


def test_skips_dead_paths(results):
    assert "/api/reports" not in results
    assert "/api/promo/banner" not in results


def test_extracts_versions(results):
    assert results["/api/v1/users"].version == "v1"
    assert results["/api/v2/users"].version == "v2"
    assert results["/api/users"].version is None