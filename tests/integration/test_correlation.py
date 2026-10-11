"""Integration tests for correlation engine."""

from pathlib import Path

import httpx
import pytest

from surfacelens.correlation import correlate, EndpointCategory
from surfacelens.discovery.http.probe import probe


BASE = "http://localhost:8000"
OPENAPI_FILE = Path("test-environment/api-target/openapi.yaml")


@pytest.fixture(scope="module")
def correlated():
    """Run probe and correlate findings once for all tests."""
    try:
        findings = probe(BASE)
        return {(cf.method, cf.path): cf for cf in correlate(findings, OPENAPI_FILE)}
    except httpx.HTTPError:
        pytest.skip("test target not running on localhost:8000")


def test_aligned_endpoints(correlated):
    """Documented and observed endpoints should be ALIGNED."""
    # From ground-truth.md: documented=yes, live=yes
    aligned = [
        ("GET", "/api/users"),
        ("GET", "/api/orders"),
        ("GET", "/api/products"),
    ]

    for method, path in aligned:
        assert (method, path) in correlated
        cf = correlated[(method, path)]
        assert cf.category == EndpointCategory.ALIGNED
        assert cf.documented is True
        assert cf.primary_status == 200


def test_legacy_endpoints(correlated):
    """Versioned undocumented endpoints should be LEGACY."""
    # From ground-truth.md: v1/v2 paths, not in openapi.yaml
    legacy = [
        ("GET", "/api/v1/users"),
        ("GET", "/api/v1/orders"),
        ("GET", "/api/v2/users"),
    ]

    for method, path in legacy:
        assert (method, path) in correlated
        cf = correlated[(method, path)]
        assert cf.category == EndpointCategory.LEGACY
        assert cf.documented is False
        assert cf.version in ["v1", "v2"]


def test_shadow_endpoints(correlated):
    """Undocumented internal/admin endpoints should be SHADOW."""
    # From ground-truth.md: not in openapi.yaml, internal/admin paths
    shadow = [
        ("GET", "/api/internal/config"),
        ("GET", "/api/internal/metrics"),
        ("GET", "/api/admin/debug"),
    ]

    for method, path in shadow:
        assert (method, path) in correlated
        cf = correlated[(method, path)]
        assert cf.category == EndpointCategory.SHADOW
        assert cf.documented is False


def test_shadow_mobile_endpoints(correlated):
    """Mobile-only endpoints should be SHADOW."""
    # From ground-truth.md: found via JavaScript, not documented
    shadow_mobile = [
        ("GET", "/api/mobile/profile"),
        ("GET", "/api/mobile/settings"),
    ]

    for method, path in shadow_mobile:
        assert (method, path) in correlated
        cf = correlated[(method, path)]
        assert cf.category == EndpointCategory.SHADOW
        assert cf.documented is False


def test_protected_endpoint_kept(correlated):
    """401/403 endpoints should be kept and classified."""
    # From ground-truth.md: /api/admin/debug returns 401
    assert ("GET", "/api/admin/debug") in correlated
    cf = correlated[("GET", "/api/admin/debug")]
    assert cf.category == EndpointCategory.SHADOW
    assert cf.primary_status == 401


def test_documented_not_observed(correlated):
    """Documented but not live endpoints should be DOCUMENTED_NOT_OBSERVED."""
    # From ground-truth.md: /api/reports is documented but returns 404
    assert ("GET", "/api/reports") in correlated
    cf = correlated[("GET", "/api/reports")]
    assert cf.category == EndpointCategory.DOCUMENTED_NOT_OBSERVED
    assert cf.documented is True
    assert cf.source_count == 0  # Not observed live


def test_404_endpoints_not_present(correlated):
    """404 responses should not be in correlated results."""
    # /api/reports returns 404 and should be DOCUMENTED_NOT_OBSERVED
    # /api/promo/banner returns 404 and should not appear at all (not documented)

    # Check /api/promo/banner is not in observed findings
    assert ("GET", "/api/promo/banner") not in correlated


def test_health_endpoint_classified(correlated):
    """Health endpoint should be UNKNOWN (undocumented, non-API path)."""
    assert ("GET", "/health") in correlated
    cf = correlated[("GET", "/health")]
    assert cf.category == EndpointCategory.UNKNOWN
    assert cf.documented is False


def test_confidence_scores(correlated):
    """Confidence should increase with more sources."""
    # Single source findings should have lower confidence
    for cf in correlated.values():
        if cf.source_count == 1:
            assert cf.confidence >= 0.5
        elif cf.source_count >= 2:
            assert cf.confidence >= 0.75


def test_source_count(correlated):
    """Source count should match number of collectors that found it."""
    for cf in correlated.values():
        if cf.source_count > 0:
            assert len(cf.sources) == cf.source_count
            assert len(cf.findings) >= cf.source_count


def test_all_ground_truth_cases_covered(correlated):
    """Verify all cases from ground-truth.md are handled correctly."""

    # Count categories
    categories = {}
    for cf in correlated.values():
        categories[cf.category] = categories.get(cf.category, 0) + 1

    # Should have findings in all major categories
    assert EndpointCategory.ALIGNED in categories
    assert EndpointCategory.SHADOW in categories
    assert EndpointCategory.LEGACY in categories
    assert EndpointCategory.DOCUMENTED_NOT_OBSERVED in categories

    # Specific counts based on ground-truth
    aligned_count = sum(1 for cf in correlated.values() if cf.category == EndpointCategory.ALIGNED)
    assert aligned_count >= 3  # At least users, orders, products

    legacy_count = sum(1 for cf in correlated.values() if cf.category == EndpointCategory.LEGACY)
    assert legacy_count >= 3  # v1/users, v1/orders, v2/users

    shadow_count = sum(1 for cf in correlated.values() if cf.category == EndpointCategory.SHADOW)
    assert shadow_count >= 5  # internal/config, internal/metrics, admin/debug, mobile/*, health
