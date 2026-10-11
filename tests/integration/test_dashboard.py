"""Integration tests for SurfaceLens Web Dashboard."""

from pathlib import Path
import httpx
import pytest

from surfacelens.backend.api import app
from starlette.testclient import TestClient

client = TestClient(app)


def test_dashboard_endpoint_serves_html():
    """GET /dashboard should return HTML content with 200 OK."""
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "SurfaceLens" in response.text
    assert "Shadow API" in response.text


def test_dashboard_slash_endpoint():
    """GET /dashboard/ should also return HTML content with 200 OK."""
    response = client.get("/dashboard/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "SurfaceLens" in response.text


def test_dashboard_contains_critical_ui_elements():
    """Dashboard HTML must include key UI components."""
    response = client.get("/dashboard")
    text = response.text

    # Hero / KPI Cards
    assert "statTotal" in text
    assert "statShadow" in text
    assert "statLegacy" in text
    assert "statAligned" in text

    # Charts
    assert "categoryChart" in text
    assert "methodsChart" in text

    # Findings explorer table
    assert "findingsTableBody" in text
    assert "searchInput" in text

    # Scan launcher modal
    assert "scanModal" in text
    assert "scanTargetUrl" in text


def test_dashboard_static_file_exists():
    """The index.html file should physically exist in the dashboard directory."""
    static_file = Path("src/surfacelens/dashboard/static/index.html")
    assert static_file.exists()
    assert static_file.is_file()
    assert static_file.stat().st_size > 500  # Non-trivial file
