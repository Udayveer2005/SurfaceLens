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
        "authorized": True,
        "authorization_allowlist": [TEST_TARGET],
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
        "authorized": True,
        "authorization_allowlist": [TEST_TARGET],
    }
    create_response = api_client.post("/scans", json=payload)
    scan_id = create_response.json()["scan_id"]

    # Get scan status
    response = api_client.get(f"/scans/{scan_id}")
    assert response.status_code == 200

    data = response.json()
    assert data["scan_id"] == scan_id
    assert data["status"] in ["pending", "running", "awaiting_review"]


def test_scan_completes_successfully(api_client, test_target_available):
    """Scan should complete and return findings."""
    # Create a scan
    payload = {
        "target_url": TEST_TARGET,
        "collectors": ["http_probe"],
        "openapi_file": "test-environment/api-target/openapi.yaml",
        "delay": 0,
        "authorized": True,
        "authorization_allowlist": [TEST_TARGET],
    }
    create_response = api_client.post("/scans", json=payload)
    scan_id = create_response.json()["scan_id"]

    # Poll for completion (max 10 seconds)
    max_attempts = 20
    for _ in range(max_attempts):
        response = api_client.get(f"/scans/{scan_id}")
        status = response.json()["status"]

        if status == "awaiting_review":
            break
        elif status == "failed":
            pytest.fail(f"Scan failed: {response.json().get('error')}")

        time.sleep(0.5)
    else:
        pytest.fail("Scan did not complete within timeout")

    # Verify completion
    data = response.json()
    assert data["status"] == "awaiting_review"
    assert data["total_findings"] > 0


def test_get_recon_results(api_client, test_target_available):
    """GET /scans/{scan_id}/recon should return Phase 1 findings."""
    # Create and wait for scan
    payload = {
        "target_url": TEST_TARGET,
        "collectors": ["http_probe"],
        "openapi_file": "test-environment/api-target/openapi.yaml",
        "delay": 0,
        "authorized": True,
        "authorization_allowlist": [TEST_TARGET],
    }
    create_response = api_client.post("/scans", json=payload)
    scan_id = create_response.json()["scan_id"]

    # Wait for completion
    for _ in range(20):
        response = api_client.get(f"/scans/{scan_id}")
        if response.json()["status"] == "awaiting_review":
            break
        time.sleep(0.5)

    response = api_client.get(f"/scans/{scan_id}/recon")
    assert response.status_code == 200

    data = response.json()
    assert "scan" in data
    assert "findings" in data
    assert "metadata" in data
    assert data["scan"]["phase"] == "recon"
    assert len(data["findings"]) > 0


def test_recon_results_not_ready_for_deep_results(api_client, test_target_available):
    """Deep results remain unavailable until the later review/deep phase."""
    # Create and wait for scan
    payload = {
        "target_url": TEST_TARGET,
        "collectors": ["http_probe"],
        "openapi_file": "test-environment/api-target/openapi.yaml",
        "delay": 0,
        "authorized": True,
        "authorization_allowlist": [TEST_TARGET],
    }
    create_response = api_client.post("/scans", json=payload)
    scan_id = create_response.json()["scan_id"]

    # Wait for completion
    for _ in range(20):
        response = api_client.get(f"/scans/{scan_id}")
        if response.json()["status"] == "completed":
            break
        time.sleep(0.5)

    response = api_client.get(f"/scans/{scan_id}/results")
    assert response.status_code == 400
    assert "awaiting_review" in response.json()["detail"]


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
        "authorized": True,
        "authorization_allowlist": [TEST_TARGET],
    }
    create_response = api_client.post("/scans", json=payload)
    scan_id = create_response.json()["scan_id"]

    # Immediately try to get results
    response = api_client.get(f"/scans/{scan_id}/results")

    # Should fail if not completed yet
    if response.status_code == 400:
        assert "not completed" in response.json()["detail"].lower()


def test_scan_with_multiple_collectors_runs_recon(api_client, test_target_available):
    """Collector selection cannot bypass the Phase 1 recon gate."""
    payload = {
        "target_url": TEST_TARGET,
        "collectors": ["http_probe", "crawler"],
        "openapi_file": "test-environment/api-target/openapi.yaml",
        "delay": 0,
        "max_pages": 2,
        "authorized": True,
        "authorization_allowlist": [TEST_TARGET],
    }
    create_response = api_client.post("/scans", json=payload)
    scan_id = create_response.json()["scan_id"]

    for _ in range(30):
        response = api_client.get(f"/scans/{scan_id}")
        if response.json()["status"] == "awaiting_review":
            break
        time.sleep(1)

    response = api_client.get(f"/scans/{scan_id}/recon")
    assert response.status_code == 200
    assert response.json()["scan"]["phase"] == "recon"


def test_recon_metadata_structure(api_client, test_target_available):
    """Recon response exposes metadata without deep-scan category counts."""
    payload = {
        "target_url": TEST_TARGET,
        "collectors": ["http_probe"],
        "openapi_file": "test-environment/api-target/openapi.yaml",
        "delay": 0,
        "authorized": True,
        "authorization_allowlist": [TEST_TARGET],
    }
    create_response = api_client.post("/scans", json=payload)
    scan_id = create_response.json()["scan_id"]

    # Wait for the recon phase to finish.
    for _ in range(20):
        response = api_client.get(f"/scans/{scan_id}")
        if response.json()["status"] == "awaiting_review":
            break
        time.sleep(0.5)

    response = api_client.get(f"/scans/{scan_id}/recon")
    assert response.status_code == 200
    data = response.json()
    assert "metadata" in data
    assert "spec_candidates" in data["metadata"]
    assert "sitemap_paths" in data["metadata"]
