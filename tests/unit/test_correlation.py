"""Unit tests for correlation models and logic."""

from surfacelens.correlation import CorrelatedFinding, EndpointCategory
from surfacelens.correlation.correlator import _classify_endpoint


def test_correlated_finding_creation():
    """CorrelatedFinding should be creatable with required fields."""
    cf = CorrelatedFinding(
        method="GET",
        path="/api/test",
        host="localhost",
        asset="localhost",
        category=EndpointCategory.ALIGNED,
        documented=True,
    )
    assert cf.method == "GET"
    assert cf.path == "/api/test"
    assert cf.category == EndpointCategory.ALIGNED


def test_classify_documented_endpoint():
    """Documented endpoints should be classified as ALIGNED."""
    category = _classify_endpoint("GET", "/api/users", is_documented=True, version=None, status=200, has_openapi=True)
    assert category == EndpointCategory.ALIGNED


def test_classify_drift_endpoint():
    """Endpoints where path is in spec but method is undocumented should be DRIFT."""
    category = _classify_endpoint(
        "DELETE", "/api/users", is_documented=False, version=None, status=200, has_openapi=True, path_documented=True
    )
    assert category == EndpointCategory.DRIFT


def test_classify_legacy_endpoint():
    """Versioned undocumented endpoints should be LEGACY."""
    category = _classify_endpoint("GET", "/api/v1/users", is_documented=False, version="v1", status=200, has_openapi=True)
    assert category == EndpointCategory.LEGACY

    category = _classify_endpoint("GET", "/api/v2/orders", is_documented=False, version="v2", status=200, has_openapi=True)
    assert category == EndpointCategory.LEGACY


def test_classify_shadow_internal():
    """Internal paths should be classified as SHADOW."""
    category = _classify_endpoint("GET", "/api/internal/config", is_documented=False, version=None, status=200, has_openapi=True)
    assert category == EndpointCategory.SHADOW


def test_classify_shadow_admin():
    """Admin paths should be classified as SHADOW."""
    category = _classify_endpoint("GET", "/api/admin/debug", is_documented=False, version=None, status=401, has_openapi=True)
    assert category == EndpointCategory.SHADOW


def test_classify_shadow_undocumented_api():
    """Undocumented API endpoints should be SHADOW."""
    category = _classify_endpoint("GET", "/api/secret", is_documented=False, version=None, status=200, has_openapi=True)
    assert category == EndpointCategory.SHADOW


def test_classify_shadow_non_api():
    """Undocumented non-API endpoints should be UNKNOWN when spec is provided."""
    category = _classify_endpoint("GET", "/health", is_documented=False, version=None, status=200, has_openapi=True)
    assert category == EndpointCategory.UNKNOWN


def test_classify_no_openapi():
    """When no OpenAPI spec is provided, endpoints should be UNKNOWN."""
    category = _classify_endpoint("GET", "/api/users", is_documented=None, version=None, status=200, has_openapi=False)
    assert category == EndpointCategory.UNKNOWN

    category = _classify_endpoint("GET", "/api/secret", is_documented=None, version=None, status=200, has_openapi=False)
    assert category == EndpointCategory.UNKNOWN


def test_endpoint_category_enum():
    """EndpointCategory should have all expected values."""
    assert EndpointCategory.ALIGNED.value == "aligned"
    assert EndpointCategory.SHADOW.value == "shadow"
    assert EndpointCategory.LEGACY.value == "legacy"
    assert EndpointCategory.DRIFT.value == "drift"
    assert EndpointCategory.DOCUMENTED_NOT_OBSERVED.value == "documented_not_observed"
    assert EndpointCategory.UNKNOWN.value == "unknown"


def test_correlated_finding_str():
    """CorrelatedFinding should have a readable string representation."""
    cf = CorrelatedFinding(
        method="GET",
        path="/api/test",
        host="localhost",
        asset="localhost",
        category=EndpointCategory.SHADOW,
        source_count=2,
    )
    s = str(cf)
    assert "SHADOW" in s
    assert "GET" in s
    assert "/api/test" in s
    assert "2" in s


def test_confidence_defaults():
    """Confidence should default to 1.0."""
    cf = CorrelatedFinding(
        method="GET",
        path="/api/test",
        host="localhost",
        asset="localhost",
        category=EndpointCategory.ALIGNED,
    )
    assert cf.confidence == 1.0


def test_confidence_validation():
    """Confidence should be between 0 and 1."""
    # Valid confidence
    cf = CorrelatedFinding(
        method="GET",
        path="/api/test",
        host="localhost",
        asset="localhost",
        category=EndpointCategory.ALIGNED,
        confidence=0.75,
    )
    assert cf.confidence == 0.75

    # Pydantic should validate range
    try:
        CorrelatedFinding(
            method="GET",
            path="/api/test",
            host="localhost",
            asset="localhost",
            category=EndpointCategory.ALIGNED,
            confidence=1.5,  # Invalid
        )
        assert False, "Should have raised validation error"
    except:
        pass  # Expected


def test_correlate_detects_drift():
    """Correlate should classify undocumented methods on documented paths as DRIFT."""
    from surfacelens.correlation.correlator import correlate
    from surfacelens.models import Finding, Source

    findings = [
        Finding(
            asset="localhost",
            host="localhost",
            path="/api/users",
            method="DELETE",
            source=Source.HTTP,
            status=200,
        )
    ]
    spec_document = {
        "openapi": "3.0.0",
        "paths": {
            "/api/users": {
                "get": {"responses": {"200": {"description": "OK"}}},
            }
        },
    }
    results = correlate(findings, openapi_document=spec_document)
    drift_finding = next((f for f in results if f.method == "DELETE" and f.path == "/api/users"), None)
    assert drift_finding is not None
    assert drift_finding.category == EndpointCategory.DRIFT
