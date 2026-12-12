"""End-to-end regression tests validating the full SurfaceLens pipeline against docs/ground-truth.md."""

from pathlib import Path
import sys

import httpx
import pytest

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from scripts.evaluate_ground_truth import evaluate_against_ground_truth, run_full_pipeline
from surfacelens.correlation import EndpointCategory
from surfacelens.risk import RiskLevel

TARGET_URL = "http://localhost:8000"
OPENAPI_PATH = Path("test-environment/api-target/openapi.yaml")


@pytest.fixture(scope="module")
def full_pipeline_results():
    """Execute the full two-phase SurfaceLens pipeline against the Docker test target."""
    try:
        httpx.get(f"{TARGET_URL}/health", timeout=2.0)
    except httpx.HTTPError:
        pytest.skip("Docker test target not running on localhost:8000")

    correlated, stats = run_full_pipeline(TARGET_URL, OPENAPI_PATH)
    by_key = {(cf.method.upper(), cf.path): cf for cf in correlated}
    evaluation = evaluate_against_ground_truth(correlated)
    return correlated, by_key, stats, evaluation


def test_aligned_endpoints_detected_and_low_risk(full_pipeline_results):
    _, by_key, _, _ = full_pipeline_results
    for path in ("/api/users", "/api/users/{param}", "/api/orders", "/api/products"):
        cf = by_key[("GET", path)]
        assert cf.category == EndpointCategory.ALIGNED
        assert cf.documented is True
        assert cf.risk is not None
        assert cf.risk.level in (RiskLevel.INFO, RiskLevel.LOW)


def test_documented_not_observed_endpoints(full_pipeline_results):
    _, by_key, _, _ = full_pipeline_results
    reports = by_key[("GET", "/api/reports")]
    assert reports.category == EndpointCategory.DOCUMENTED_NOT_OBSERVED
    assert reports.documented is True
    assert reports.source_count == 0


def test_legacy_endpoints_detected_and_prioritized(full_pipeline_results):
    _, by_key, _, _ = full_pipeline_results
    for path in ("/api/v1/users", "/api/v1/orders", "/api/v2/users"):
        cf = by_key[("GET", path)]
        assert cf.category == EndpointCategory.LEGACY
        assert cf.documented is False
        assert cf.primary_status == 200
        assert cf.risk is not None
        assert cf.risk.level in (RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_shadow_and_protected_endpoints_detected(full_pipeline_results):
    _, by_key, _, _ = full_pipeline_results

    for path in ("/api/internal/config", "/api/internal/metrics"):
        cf = by_key[("GET", path)]
        assert cf.category == EndpointCategory.SHADOW
        assert cf.primary_status == 200
        assert cf.risk is not None
        assert cf.risk.level == RiskLevel.CRITICAL

    admin_debug = by_key[("GET", "/api/admin/debug")]
    assert admin_debug.category == EndpointCategory.SHADOW
    assert admin_debug.primary_status == 401
    assert admin_debug.risk is not None
    # 401 auth damping lowers score compared to unauthenticated 200 internal APIs
    assert admin_debug.risk.score < by_key[("GET", "/api/internal/config")].risk.score


def test_js_only_and_dead_reference_handling(full_pipeline_results):
    _, by_key, _, _ = full_pipeline_results

    for path in ("/api/mobile/profile", "/api/mobile/settings"):
        cf = by_key[("GET", path)]
        assert cf.category == EndpointCategory.SHADOW
        assert "javascript" in cf.sources
        assert "enumeration" in cf.sources
        assert cf.primary_status == 200

    # Dead reference in app.js must be pruned after 404 deep verification
    assert ("GET", "/api/promo/banner") not in by_key


def test_benign_endpoints_score_info(full_pipeline_results):
    _, by_key, _, _ = full_pipeline_results

    health = by_key[("GET", "/health")]
    assert health.category == EndpointCategory.UNKNOWN
    assert health.risk is not None
    assert health.risk.level == RiskLevel.INFO
    assert health.risk.score == 0

    spec = by_key[("GET", "/openapi.yaml")]
    assert spec.risk is not None
    assert spec.risk.level == RiskLevel.INFO
    assert spec.risk.score == 0


def test_ground_truth_evaluation_threshold(full_pipeline_results):
    _, _, _, evaluation = full_pipeline_results
    # 15 out of 17 ground truth cases match directly (only POST /api/orders and DELETE /api/users/{id}
    # are not probed because active collectors currently issue read-only GET requests).
    assert evaluation["matched_cases"] >= 15
    assert evaluation["total_cases"] == 17
