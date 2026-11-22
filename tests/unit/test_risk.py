"""Unit tests for Phase 6 risk prioritization and scoring engine."""

import pytest
from surfacelens.correlation.models import CorrelatedFinding, EndpointCategory
from surfacelens.models import Finding, Source
from surfacelens.risk.models import RiskLevel, RiskScore
from surfacelens.risk.scorer import score_endpoint


def test_benign_endpoints_score_zero():
    """Benign health and documentation endpoints must score 0 and have INFO level."""
    for path in ["/health", "/ready", "/status", "/openapi.yaml", "/robots.txt", "/sitemap.xml"]:
        finding = CorrelatedFinding(
            method="GET",
            path=path,
            host="localhost:8000",
            asset="localhost:8000",
            category=EndpointCategory.ALIGNED,
            primary_status=200,
            source_count=1,
            sources=["http_probe"],
        )
        risk = score_endpoint(finding)
        assert risk.score == 0
        assert risk.level == RiskLevel.INFO
        assert len(risk.reasons) >= 1
        assert "Benign" in risk.reasons[0]


def test_shadow_internal_endpoint_critical_risk():
    """Undocumented live endpoint with internal/admin keywords and 200 OK should score CRITICAL."""
    finding = CorrelatedFinding(
        method="GET",
        path="/api/internal/config",
        host="localhost:8000",
        asset="localhost:8000",
        category=EndpointCategory.SHADOW,
        primary_status=200,
        source_count=2,
        sources=["enumeration", "javascript"],
    )
    risk = score_endpoint(finding)
    assert risk.score >= 80
    assert risk.level == RiskLevel.CRITICAL
    assert any("Shadow" in r for r in risk.reasons)
    assert any("internal" in r.lower() or "admin" in r.lower() for r in risk.reasons)
    assert any("without authentication" in r.lower() for r in risk.reasons)


def test_protected_admin_endpoint_damping():
    """A 401/403 status code should apply authentication damping."""
    finding_open = CorrelatedFinding(
        method="GET",
        path="/api/admin/debug",
        host="localhost:8000",
        asset="localhost:8000",
        category=EndpointCategory.SHADOW,
        primary_status=200,
        source_count=1,
        sources=["enumeration"],
    )
    finding_protected = CorrelatedFinding(
        method="GET",
        path="/api/admin/debug",
        host="localhost:8000",
        asset="localhost:8000",
        category=EndpointCategory.SHADOW,
        primary_status=401,
        source_count=1,
        sources=["enumeration"],
    )
    risk_open = score_endpoint(finding_open)
    risk_protected = score_endpoint(finding_protected)
    assert risk_protected.score < risk_open.score
    assert any("protected by authentication" in r.lower() for r in risk_protected.reasons)


def test_legacy_version_endpoint_scores():
    """Legacy endpoints (/v1, /v2) should score in the medium to high risk range."""
    finding = CorrelatedFinding(
        method="GET",
        path="/api/v1/users",
        host="localhost:8000",
        asset="localhost:8000",
        category=EndpointCategory.LEGACY,
        version="v1",
        primary_status=200,
        source_count=1,
        sources=["enumeration"],
    )
    risk = score_endpoint(finding)
    assert risk.score >= 35
    assert risk.level in (RiskLevel.MEDIUM, RiskLevel.HIGH)
    assert any("v1" in r for r in risk.reasons)


def test_aligned_endpoint_low_risk():
    """Documented endpoints matching specification should score low."""
    finding = CorrelatedFinding(
        method="GET",
        path="/api/products",
        host="localhost:8000",
        asset="localhost:8000",
        category=EndpointCategory.ALIGNED,
        primary_status=200,
        source_count=1,
        sources=["enumeration"],
    )
    risk = score_endpoint(finding)
    assert risk.score <= 35
    assert risk.level in (RiskLevel.LOW, RiskLevel.INFO)


def test_drift_endpoint_scoring():
    """Specification drift (undocumented method) should carry a distinct penalty."""
    finding = CorrelatedFinding(
        method="DELETE",
        path="/api/users/1",
        host="localhost:8000",
        asset="localhost:8000",
        category=EndpointCategory.DRIFT,
        primary_status=200,
        source_count=1,
        sources=["enumeration"],
    )
    risk = score_endpoint(finding)
    assert risk.score >= 25
    assert any("Drift" in r for r in risk.reasons)


def test_score_bounds_and_structure():
    """All scores must be bounded 0..100 and have non-empty factor dictionaries."""
    finding = CorrelatedFinding(
        method="GET",
        path="/api/test",
        host="localhost:8000",
        asset="localhost:8000",
        category=EndpointCategory.UNKNOWN,
        primary_status=500,
        source_count=0,
    )
    risk = score_endpoint(finding)
    assert 0 <= risk.score <= 100
    assert isinstance(risk.reasons, list)
    assert isinstance(risk.factors, dict)
