"""Unit tests for the ground-truth evaluation helper."""

from scripts.evaluate_ground_truth import (
    GROUND_TRUTH_CASES,
    evaluate_against_ground_truth,
    format_markdown_report,
)
from surfacelens.correlation.models import CorrelatedFinding, EndpointCategory
from surfacelens.risk.models import RiskLevel, RiskScore


def _cf(method: str, path: str, category: EndpointCategory, status: int | None = 200, score: int = 0) -> CorrelatedFinding:
    return CorrelatedFinding(
        method=method,
        path=path,
        host="localhost:8000",
        asset="localhost:8000",
        category=category,
        documented=(category in (EndpointCategory.ALIGNED, EndpointCategory.DOCUMENTED_NOT_OBSERVED)),
        confidence=0.9,
        sources=["enumeration"],
        source_count=1 if status is not None else 0,
        status_codes=[status] if status is not None else [],
        primary_status=status,
        risk=RiskScore(score=score, level=RiskLevel.INFO, reasons=["test"], factors={}),
    )


def test_evaluate_perfect_match_and_extra_detection():
    findings = [
        _cf("GET", "/api/users", EndpointCategory.ALIGNED),
        _cf("GET", "/api/users/{param}", EndpointCategory.ALIGNED),
        _cf("GET", "/api/orders", EndpointCategory.ALIGNED),
        _cf("POST", "/api/orders", EndpointCategory.ALIGNED),
        _cf("GET", "/api/products", EndpointCategory.ALIGNED),
        _cf("GET", "/api/reports", EndpointCategory.DOCUMENTED_NOT_OBSERVED, status=None),
        _cf("DELETE", "/api/users/{param}", EndpointCategory.DRIFT),
        _cf("GET", "/api/v1/users", EndpointCategory.LEGACY),
        _cf("GET", "/api/v1/orders", EndpointCategory.LEGACY),
        _cf("GET", "/api/v2/users", EndpointCategory.LEGACY),
        _cf("GET", "/api/internal/config", EndpointCategory.SHADOW),
        _cf("GET", "/api/internal/metrics", EndpointCategory.SHADOW),
        _cf("GET", "/api/admin/debug", EndpointCategory.SHADOW, status=401),
        _cf("GET", "/api/mobile/profile", EndpointCategory.SHADOW),
        _cf("GET", "/api/mobile/settings", EndpointCategory.SHADOW),
        _cf("GET", "/health", EndpointCategory.UNKNOWN),
        _cf("GET", "/api/users/export", EndpointCategory.SHADOW, status=422),
    ]

    result = evaluate_against_ground_truth(findings, GROUND_TRUTH_CASES)
    assert result["total_cases"] == 17
    assert result["matched_cases"] == 17
    assert result["accuracy_pct"] == 100.0
    assert result["false_negatives"] == []
    assert len(result["extra_findings"]) == 1
    assert result["extra_findings"][0]["path"] == "/api/users/export"

    md = format_markdown_report(result)
    assert "17/17 (100.0%)" in md
    assert "Extra / False-Positive Findings" in md
