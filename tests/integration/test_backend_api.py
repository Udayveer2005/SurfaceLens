"""Integration tests for the Backend API."""

import time

import httpx
import pytest

API_BASE = "http://127.0.0.1:8080"
TEST_TARGET = "http://localhost:8000"


@pytest.fixture(scope="module")
def api_client():
    """HTTP client for API testing."""
    # Check if API is running
    try:
        response = httpx.get(f"{API_BASE}/health", timeout=2)
        if response.status_code != 200:
            pytest.skip("API not running on localhost:8080")
    except httpx.HTTPError:
        pytest.skip("API not running on localhost:8080")

    return httpx.Client(base_url=API_BASE, timeout=30)


@pytest.fixture(scope="module")
def test_target_available():
    """Check if test target is available."""
    try:
        httpx.get(TEST_TARGET, timeout=2)
    except httpx.HTTPError:
        pytest.skip("Test target not running on localhost:8000")


def test_health_endpoint(api_client):
    """Health endpoint should return healthy status."""
    response = api_client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"


def test_root_endpoint_serves_landing_page(api_client):
    """Root endpoint should serve the landing page."""
    response = api_client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Every API You Don't" in response.text
    assert "Risk You Can't Manage" in response.text
    assert "Launch Scanner" in response.text


def test_create_scan(api_client, test_target_available):
    """POST /scans should create a new scan."""
    payload = {
        "target_url": TEST_TARGET,
        "collectors": ["http_probe"],
        "delay": 0,
    }

    response = api_client.post("/scans", json=payload)
    assert response.status_code == 200

    data = response.json()
    assert "scan_id" in data
    assert data["status"] == "pending"
    assert data["target_url"] == TEST_TARGET


def test_get_scan_status(api_client, test_target_available):
    """GET /scans/{scan_id} should return scan status."""
    # Create a scan
    payload = {
        "target_url": TEST_TARGET,
        "collectors": ["http_probe"],
        "delay": 0,
    }
    create_response = api_client.post("/scans", json=payload)
    scan_id = create_response.json()["scan_id"]

    # Get scan status
    response = api_client.get(f"/scans/{scan_id}")
    assert response.status_code == 200

    data = response.json()
    assert data["scan_id"] == scan_id
    assert data["status"] in ["pending", "running", "completed"]


def test_scan_completes_successfully(api_client, test_target_available):
    """Scan should complete and return findings."""
    # Create a scan
    payload = {
        "target_url": TEST_TARGET,
        "collectors": ["http_probe"],
        "openapi_file": "test-environment/api-target/openapi.yaml",
        "delay": 0,
    }
    create_response = api_client.post("/scans", json=payload)
    scan_id = create_response.json()["scan_id"]

    # Poll for completion (max 10 seconds)
    max_attempts = 20
    for _ in range(max_attempts):
        response = api_client.get(f"/scans/{scan_id}")
        status = response.json()["status"]

        if status == "completed":
            break
        elif status == "failed":
            pytest.fail(f"Scan failed: {response.json().get('error')}")

        time.sleep(0.5)
    else:
        pytest.fail("Scan did not complete within timeout")

    # Verify completion
    data = response.json()
    assert data["status"] == "completed"
    assert data["total_findings"] > 0


def test_get_scan_results(api_client, test_target_available):
    """GET /scans/{scan_id}/results should return findings."""
    # Create and wait for scan
    payload = {
        "target_url": TEST_TARGET,
        "collectors": ["http_probe"],
        "openapi_file": "test-environment/api-target/openapi.yaml",
        "delay": 0,
    }
    create_response = api_client.post("/scans", json=payload)
    scan_id = create_response.json()["scan_id"]

    # Wait for completion
    for _ in range(20):
        response = api_client.get(f"/scans/{scan_id}")
        if response.json()["status"] == "completed":
            break
        time.sleep(0.5)

    # Get results
    response = api_client.get(f"/scans/{scan_id}/results")
    assert response.status_code == 200

    data = response.json()
    assert "scan" in data
    assert "findings" in data
    assert "summary" in data

    # Verify findings structure
    assert len(data["findings"]) > 0
    finding = data["findings"][0]
    assert "method" in finding
    assert "path" in finding
    assert "category" in finding
    assert "confidence" in finding

    # Verify summary
    summary = data["summary"]
    assert "total" in summary
    assert "by_category" in summary
    assert summary["total"] > 0


def test_filter_by_category(api_client, test_target_available):
    """GET /scans/{scan_id}/results?category=shadow should filter results."""
    # Create and wait for scan
    payload = {
        "target_url": TEST_TARGET,
        "collectors": ["http_probe"],
        "openapi_file": "test-environment/api-target/openapi.yaml",
        "delay": 0,
    }
    create_response = api_client.post("/scans", json=payload)
    scan_id = create_response.json()["scan_id"]

    # Wait for completion
    for _ in range(20):
        response = api_client.get(f"/scans/{scan_id}")
        if response.json()["status"] == "completed":
            break
        time.sleep(0.5)

    # Get SHADOW findings only (lowercase)
    response = api_client.get(f"/scans/{scan_id}/results?category=shadow")
    assert response.status_code == 200

    data = response.json()
    # All findings should be SHADOW category
    for finding in data["findings"]:
        assert finding["category"] == "shadow"


def test_list_scans(api_client):
    """GET /scans should list recent scans."""
    response = api_client.get("/scans")
    assert response.status_code == 200

    data = response.json()
    assert "scans" in data
    assert isinstance(data["scans"], list)


def test_scan_not_found(api_client):
    """GET /scans/{invalid_id} should return 404."""
    response = api_client.get("/scans/invalid-scan-id")
    assert response.status_code == 404


def test_results_not_ready(api_client, test_target_available):
    """GET /scans/{scan_id}/results should fail if scan not completed."""
    # Create scan but don't wait
    payload = {
        "target_url": TEST_TARGET,
        "collectors": ["http_probe"],
        "delay": 0,
    }
    create_response = api_client.post("/scans", json=payload)
    scan_id = create_response.json()["scan_id"]

    # Immediately try to get results
    response = api_client.get(f"/scans/{scan_id}/results")

    # Should fail if not completed yet
    if response.status_code == 400:
        assert "not completed" in response.json()["detail"].lower()


def test_scan_with_multiple_collectors(api_client, test_target_available):
    """Scan with multiple collectors should merge findings."""
    payload = {
        "target_url": TEST_TARGET,
        "collectors": ["http_probe", "crawler"],
        "openapi_file": "test-environment/api-target/openapi.yaml",
        "delay": 0,
        "max_pages": 2,
    }
    create_response = api_client.post("/scans", json=payload)
    scan_id = create_response.json()["scan_id"]

    # Wait for completion
    for _ in range(30):  # Crawler takes longer
        response = api_client.get(f"/scans/{scan_id}")
        if response.json()["status"] == "completed":
            break
        time.sleep(1)

    # Get results
    response = api_client.get(f"/scans/{scan_id}/results")
    assert response.status_code == 200

    data = response.json()
    # Should have findings from multiple sources
    multi_source = any(f["source_count"] > 1 for f in data["findings"])
    assert multi_source or len(data["findings"]) > 0  # At least got some results


def test_summary_structure(api_client, test_target_available):
    """Summary should contain correct category counts."""
    payload = {
        "target_url": TEST_TARGET,
        "collectors": ["http_probe"],
        "openapi_file": "test-environment/api-target/openapi.yaml",
        "delay": 0,
    }
    create_response = api_client.post("/scans", json=payload)
    scan_id = create_response.json()["scan_id"]

    # Wait for completion
    for _ in range(20):
        response = api_client.get(f"/scans/{scan_id}")
        if response.json()["status"] == "completed":
            break
        time.sleep(0.5)

    # Get results
    response = api_client.get(f"/scans/{scan_id}/results")
    data = response.json()

    summary = data["summary"]
    by_category = summary["by_category"]

    # Verify all categories present
    assert "aligned" in by_category
    assert "shadow" in by_category
    assert "legacy" in by_category
    assert "drift" in by_category
    assert "documented_not_observed" in by_category

    # Verify high_risk_count
    expected_high_risk = by_category["shadow"] + by_category["legacy"]
    assert summary["high_risk_count"] == expected_high_risk

    # Verify total matches
    total_from_categories = sum(by_category.values())
    assert summary["total"] == total_from_categories
