"""Unit tests for SQLite persistence layer."""

from datetime import datetime, timezone
from pathlib import Path

from surfacelens.backend.database import (
    init_db,
    save_scan,
    load_scan,
    list_scans,
    delete_scan,
    save_findings,
    load_findings,
)
from surfacelens.correlation.models import CorrelatedFinding, EndpointCategory
from surfacelens.models import Finding, Source, Environment, Evidence
from surfacelens.risk.models import RiskScore, RiskLevel


def test_init_db(tmp_path: Path):
    db_file = tmp_path / "test.db"
    init_db(db_file)
    assert db_file.exists()


def test_save_and_load_scan(tmp_path: Path):
    db_file = tmp_path / "test.db"
    init_db(db_file)

    scan_id = "test-scan-123"
    scan_data = {
        "scan_id": scan_id,
        "status": "completed",
        "phase": "deep",
        "target_url": "http://localhost:8000",
        "created_at": datetime.now(timezone.utc),
        "completed_at": datetime.now(timezone.utc),
        "total_findings": 5,
        "error": None,
        "spec_loaded": True,
        "recon_metadata": {"title": "Test API"},
        "keywords": [{"keyword": "users", "count": 2, "sources": ["http_probe"]}],
        "review": {"approved_keywords": ["users"]},
        "deep_scan": {"requested": 10, "total": 10, "stopped": False},
        "stop_requested": False,
        "generated_wordlist": ["/api/users"],
        "request": {"target_url": "http://localhost:8000", "authorized": True},
    }

    save_scan(scan_id, scan_data, db_path=db_file)
    loaded = load_scan(scan_id, db_path=db_file)

    assert loaded is not None
    assert loaded["scan_id"] == scan_id
    assert loaded["target_url"] == "http://localhost:8000"
    assert loaded["status"] == "completed"
    assert loaded["phase"] == "deep"
    assert loaded["total_findings"] == 5
    assert loaded["spec_loaded"] is True
    assert loaded["recon_metadata"]["title"] == "Test API"
    assert loaded["keywords"][0]["keyword"] == "users"
    assert isinstance(loaded["created_at"], datetime)


def test_list_scans_ordered_by_created(tmp_path: Path):
    db_file = tmp_path / "test.db"
    init_db(db_file)

    scan1 = {
        "scan_id": "scan-1",
        "status": "completed",
        "phase": "recon",
        "target_url": "http://example.com/1",
        "created_at": datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc),
    }
    scan2 = {
        "scan_id": "scan-2",
        "status": "completed",
        "phase": "deep",
        "target_url": "http://example.com/2",
        "created_at": datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
    }

    save_scan("scan-1", scan1, db_path=db_file)
    save_scan("scan-2", scan2, db_path=db_file)

    scans = list_scans(db_path=db_file)
    assert len(scans) == 2
    # scan-2 was created later, should appear first
    assert scans[0]["scan_id"] == "scan-2"
    assert scans[1]["scan_id"] == "scan-1"


def test_delete_scan_cascades_findings(tmp_path: Path):
    db_file = tmp_path / "test.db"
    init_db(db_file)

    scan_id = "to-delete"
    save_scan(scan_id, {"scan_id": scan_id, "status": "completed", "target_url": "http://test"}, db_path=db_file)
    save_findings(scan_id, [{"dummy": "finding"}], phase="recon", db_path=db_file)

    assert load_scan(scan_id, db_path=db_file) is not None
    assert load_findings(scan_id, db_path=db_file) is not None

    deleted = delete_scan(scan_id, db_path=db_file)
    assert deleted is True

    assert load_scan(scan_id, db_path=db_file) is None
    assert load_findings(scan_id, db_path=db_file) is None


def test_save_and_load_recon_findings(tmp_path: Path):
    db_file = tmp_path / "test.db"
    init_db(db_file)

    scan_id = "recon-scan"
    save_scan(scan_id, {"scan_id": scan_id, "status": "completed", "target_url": "http://test"}, db_path=db_file)

    finding = Finding(
        asset="http://localhost:8000",
        host="localhost:8000",
        path="/api/test",
        method="GET",
        source=Source.HTTP,
        status=200,
        environment=Environment.PRODUCTION,
        evidence=[Evidence(source=Source.HTTP, detail="HTTP 200 OK")],
    )

    save_findings(scan_id, [finding], phase="recon", db_path=db_file)
    loaded = load_findings(scan_id, db_path=db_file)

    assert loaded is not None
    assert len(loaded) == 1
    f = loaded[0]
    assert isinstance(f, Finding)
    assert f.path == "/api/test"
    assert f.source == Source.HTTP
    assert f.status == 200
    assert len(f.evidence) == 1


def test_save_and_load_correlated_findings_with_risk(tmp_path: Path):
    db_file = tmp_path / "test.db"
    init_db(db_file)

    scan_id = "deep-scan"
    save_scan(scan_id, {"scan_id": scan_id, "status": "completed", "target_url": "http://test"}, db_path=db_file)

    cf = CorrelatedFinding(
        method="GET",
        path="/api/internal/debug",
        host="localhost:8000",
        asset="http://localhost:8000",
        category=EndpointCategory.SHADOW,
        documented=False,
        confidence=0.9,
        sources=["http_probe", "javascript"],
        source_count=2,
        status_codes=[200],
        primary_status=200,
        risk=RiskScore(
            score=85,
            level=RiskLevel.CRITICAL,
            reasons=["Shadow endpoint", "High sensitivity admin path"],
            factors={"shadow_category": 40, "high_sensitivity_path": 25, "unauthenticated_access": 15},
        ),
    )

    save_findings(scan_id, [cf], phase="deep", db_path=db_file)
    loaded = load_findings(scan_id, db_path=db_file)

    assert loaded is not None
    assert len(loaded) == 1
    item = loaded[0]
    assert isinstance(item, CorrelatedFinding)
    assert item.path == "/api/internal/debug"
    assert item.category == EndpointCategory.SHADOW
    assert item.risk is not None
    assert item.risk.score == 85
    assert item.risk.level == RiskLevel.CRITICAL
    assert len(item.risk.reasons) == 2
