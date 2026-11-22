"""Unit tests for executive HTML report generation."""

from datetime import datetime, timezone
from fastapi.testclient import TestClient

from surfacelens.backend.api import app, scans_db, findings_db, ScanStatus
from surfacelens.backend.report import generate_html_report
from surfacelens.correlation.models import CorrelatedFinding, EndpointCategory
from surfacelens.models import Finding, Source, Evidence
from surfacelens.risk.models import RiskScore, RiskLevel


def test_generate_html_report_structure():
    scan = {
        "scan_id": "test-report-scan-1",
        "target_url": "http://localhost:8000",
        "status": "completed",
        "created_at": datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        "completed_at": datetime(2026, 1, 1, 12, 5, 0, tzinfo=timezone.utc),
    }

    findings = [
        {
            "method": "GET",
            "path": "/api/internal/debug",
            "host": "localhost:8000",
            "category": "shadow",
            "documented": False,
            "confidence": 0.9,
            "sources": ["http_probe"],
            "source_count": 1,
            "status_codes": [200],
            "primary_status": 200,
            "risk": {
                "score": 85,
                "level": "critical",
                "reasons": ["Undocumented live endpoint", "High sensitivity admin path"],
            },
            "evidence": [
                {"source": "http_probe", "detail": "HTTP 200 OK"}
            ],
        },
        {
            "method": "GET",
            "path": "/health",
            "host": "localhost:8000",
            "category": "aligned",
            "documented": True,
            "confidence": 1.0,
            "sources": ["http_probe", "openapi"],
            "source_count": 2,
            "status_codes": [200],
            "primary_status": 200,
            "risk": {
                "score": 0,
                "level": "info",
                "reasons": ["Benign utility endpoint"],
            },
            "evidence": [],
        },
    ]

    summary = {
        "total": 2,
        "by_category": {"shadow": 1, "aligned": 1, "legacy": 0, "drift": 0, "documented_not_observed": 0},
        "by_risk": {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 1},
        "high_risk_count": 1,
    }

    html = generate_html_report(scan, findings, summary)

    assert "<!DOCTYPE html>" in html
    assert "SurfaceLens Security Report" in html
    assert "http://localhost:8000" in html
    assert "/api/internal/debug" in html
    assert "CRITICAL" in html
    assert "Shadow API" in html
    assert "Executive Summary" in html
    assert "Exposure Risk Distribution" in html
    assert "Endpoint Classification" in html
    assert "Evidence &amp; Risk Factor Details" in html or "Evidence & Risk Factor Details" in html


def test_api_report_endpoint_success():
    client = TestClient(app)
    scan_id = "test-completed-report"

    scan = {
        "scan_id": scan_id,
        "status": ScanStatus.COMPLETED,
        "phase": "deep",
        "target_url": "http://localhost:8000",
        "created_at": datetime.now(timezone.utc),
        "completed_at": datetime.now(timezone.utc),
        "total_findings": 1,
        "error": None,
        "spec_loaded": True,
        "recon_metadata": {},
        "keywords": [],
        "review": None,
        "deep_scan": {},
        "stop_requested": False,
        "generated_wordlist": [],
        "request": None,
    }
    scans_db[scan_id] = scan

    cf = CorrelatedFinding(
        method="GET",
        path="/api/secret",
        host="localhost:8000",
        asset="http://localhost:8000",
        category=EndpointCategory.SHADOW,
        documented=False,
        confidence=0.9,
        sources=["http_probe"],
        source_count=1,
        status_codes=[200],
        primary_status=200,
        risk=RiskScore(
            score=80,
            level=RiskLevel.CRITICAL,
            reasons=["Shadow endpoint"],
            factors={"shadow_category": 40},
        ),
        findings=[
            Finding(
                asset="http://localhost:8000",
                host="localhost:8000",
                path="/api/secret",
                method="GET",
                source=Source.HTTP,
                status=200,
                evidence=[Evidence(source=Source.HTTP, detail="HTTP 200 OK observed")],
            )
        ],
    )
    findings_db[scan_id] = [cf]

    response = client.get(f"/scans/{scan_id}/report")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "SurfaceLens Security Report" in response.text
    assert "/api/secret" in response.text
    assert "CRITICAL (80)" in response.text


def test_api_report_endpoint_not_completed():
    client = TestClient(app)
    scan_id = "test-running-report"

    scans_db[scan_id] = {
        "scan_id": scan_id,
        "status": ScanStatus.RUNNING,
        "phase": "deep",
        "target_url": "http://localhost:8000",
        "created_at": datetime.now(timezone.utc),
    }

    response = client.get(f"/scans/{scan_id}/report")
    assert response.status_code == 400
    assert "not completed" in response.json()["detail"]


def test_api_report_endpoint_not_found():
    client = TestClient(app)
    response = client.get("/scans/nonexistent-id-999/report")
    assert response.status_code == 404
