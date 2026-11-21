"""
SurfaceLens Backend API

REST API for running scans and querying endpoint findings.
"""

import re
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlsplit
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from surfacelens.correlation import correlate, CorrelatedFinding, EndpointCategory
from surfacelens.backend.review import clean_wordlist, estimate_scan, merge_wordlist
from surfacelens.discovery.keywords import extract_keywords
from surfacelens.discovery.recon import recon
from surfacelens.models import Finding

# Regex to find <script src="..."> tags in HTML.
_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)


def _discover_js_bundles(
    target_url: str,
    verify_ssl: bool = True,
    timeout: float = 8.0,
    headers: Optional[Dict[str, str]] = None,
) -> list[str]:
    """Fetch the root page and return same-origin JS bundle URLs."""
    host = urlsplit(target_url).netloc
    urls: list[str] = []
    try:
        r = httpx.get(
            target_url,
            timeout=timeout,
            follow_redirects=True,
            verify=verify_ssl,
            headers=headers or {},
        )
        for src in _SCRIPT_SRC_RE.findall(r.text):
            if src.startswith("//"):
                src = urlsplit(target_url).scheme + ":" + src
            if src.startswith("/"):
                src = urljoin(target_url, src)
            parsed = urlsplit(src)
            if parsed.netloc == host and parsed.path.endswith(".js"):
                urls.append(src)
    except Exception:
        pass
    return urls


# API Models
class ScanRequest(BaseModel):
    target_url: str = Field(..., description="Target URL to scan (e.g., http://localhost:8000)")
    openapi_file: Optional[str] = Field(None, description="Path to OpenAPI spec file")
    collectors: List[str] = Field(
        default=["recon"],
        description="Recon collector selection; deep collectors run after review"
    )
    max_pages: int = Field(10, description="Max pages for crawler (if enabled)")
    delay: float = Field(0.5, description="Delay between requests in seconds (politeness)")
    verify_ssl: bool = Field(True, description="Verify SSL certificates")
    custom_headers: Dict[str, str] = Field(default_factory=dict, description="Custom headers to send with requests (e.g. Authorization)")
    authorized: bool = Field(..., description="Confirm you own or are authorized to test this target")
    authorization_allowlist: List[str] = Field(default_factory=list, description="Approved hostnames or URL prefixes for this scan")


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    AWAITING_REVIEW = "awaiting_review"
    COMPLETED = "completed"
    FAILED = "failed"


class ScanResponse(BaseModel):
    scan_id: str
    status: ScanStatus
    phase: str
    target_url: str
    created_at: datetime
    completed_at: Optional[datetime] = None
    total_findings: int = 0
    error: Optional[str] = None
    spec_loaded: bool = False
    recon_metadata: dict = Field(default_factory=dict)


class FindingResponse(BaseModel):
    """API response model for a correlated finding."""
    method: str
    path: str
    host: str
    category: str
    documented: Optional[bool]
    confidence: float
    sources: List[str]
    source_count: int
    status_codes: List[int]
    primary_status: Optional[int]
    version: Optional[str]
    target_url: str
    evidence: List[dict] = Field(default_factory=list)


class ScanResultResponse(BaseModel):
    scan: ScanResponse
    findings: List[FindingResponse]
    summary: dict


class ReconResultResponse(BaseModel):
    scan: ScanResponse
    findings: List[dict]
    metadata: dict


class KeywordResponse(BaseModel):
    keyword: str
    count: int
    sources: List[str]


class KeywordResultResponse(BaseModel):
    scan: ScanResponse
    keywords: List[KeywordResponse]


class ReviewRequest(BaseModel):
    approved_keywords: List[str] = Field(default_factory=list)
    uploaded_wordlist: str = ""
    uploaded_filename: Optional[str] = None
    bundled_list: str = "small"
    delay: float = Field(0.5, ge=0.0)


class ReviewResponse(BaseModel):
    scan: ScanResponse
    merged_candidates: List[str]
    estimate: dict


# In-memory storage (replace with DB in production)
scans_db = {}
findings_db = {}

# Dashboard static files path
DASHBOARD_DIR = Path(__file__).parent.parent / "dashboard"
STATIC_DIR = DASHBOARD_DIR / "static"


# FastAPI app
app = FastAPI(
    title="SurfaceLens API",
    description="Shadow API detection and endpoint discovery",
    version="0.1.0"
)

if STATIC_DIR.exists():
    app.mount("/dashboard-static", StaticFiles(directory=STATIC_DIR), name="dashboard-static")


@app.get("/dashboard", response_class=FileResponse)
@app.get("/dashboard/", response_class=FileResponse)
def dashboard():
    """Web dashboard interface for SurfaceLens."""
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="Dashboard UI not found")
    return FileResponse(index_file)


@app.get("/", response_class=FileResponse)
def root():
    """Landing page."""
    landing_file = DASHBOARD_DIR / "static" / "landing.html"
    if landing_file.exists():
        return FileResponse(landing_file)
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
def health():
    """Health check endpoint."""
    return {"status": "healthy"}


@app.post("/scans", response_model=ScanResponse)
def create_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """Create a recon scan after explicit authorization confirmation."""
    if not request.authorized:
        raise HTTPException(status_code=403, detail="Authorization confirmation is required")
    if not request.authorization_allowlist:
        raise HTTPException(status_code=403, detail="An authorization allowlist entry is required")
    target = request.target_url.rstrip("/")
    if not any(target == entry.rstrip("/") or target.startswith(entry.rstrip("/") + "/") for entry in request.authorization_allowlist):
        raise HTTPException(status_code=403, detail="Target is not in the authorization allowlist")

    scan_id = str(uuid4())

    scan = {
        "scan_id": scan_id,
        "status": ScanStatus.PENDING,
        "phase": "recon",
        "target_url": request.target_url,
        "created_at": datetime.utcnow(),
        "completed_at": None,
        "total_findings": 0,
        "error": None,
        "spec_loaded": bool(request.openapi_file),
        "recon_metadata": {},
        "keywords": [],
        "review": None,
        "request": request,
    }

    scans_db[scan_id] = scan

    # Run scan in background
    background_tasks.add_task(run_scan, scan_id, request)

    return ScanResponse(**scan)


def run_scan(scan_id: str, request: ScanRequest):
    """Run only Phase 1 recon and pause for keyword review."""
    try:
        scans_db[scan_id]["status"] = ScanStatus.RUNNING
        findings, metadata = recon(
            request.target_url,
            timeout=8.0,
            verify_ssl=request.verify_ssl,
            custom_headers=request.custom_headers or {},
            max_pages=request.max_pages,
        )
        findings_db[scan_id] = findings
        scans_db[scan_id]["keywords"] = extract_keywords(findings, metadata)
        scans_db[scan_id].update({
            "status": ScanStatus.AWAITING_REVIEW,
            "phase": "recon",
            "completed_at": datetime.utcnow(),
            "total_findings": len(findings),
            "recon_metadata": metadata,
            "spec_loaded": bool(request.openapi_file or metadata.get("spec_detected")),
        })
    except Exception as e:
        scans_db[scan_id].update({
            "status": ScanStatus.FAILED,
            "completed_at": datetime.utcnow(),
            "error": str(e),
        })


@app.get("/scans/{scan_id}", response_model=ScanResponse)
def get_scan(scan_id: str):
    """Get scan status and metadata."""
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")

    return ScanResponse(**scans_db[scan_id])


@app.get("/scans/{scan_id}/recon", response_model=ReconResultResponse)
def get_recon_results(scan_id: str):
    """Return Phase 1 recon findings for review before deep scanning."""
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan = scans_db[scan_id]
    if scan["phase"] != "recon":
        raise HTTPException(status_code=409, detail="Recon results are no longer the active phase")
    return ReconResultResponse(
        scan=ScanResponse(**scan),
        findings=[finding.model_dump(mode="json") for finding in findings_db.get(scan_id, [])],
        metadata=scan.get("recon_metadata", {}),
    )


@app.get("/scans/{scan_id}/keywords", response_model=KeywordResultResponse)
def get_scan_keywords(scan_id: str):
    """Return normalized keyword candidates from Phase 1 recon."""
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan = scans_db[scan_id]
    if scan["phase"] != "recon":
        raise HTTPException(status_code=409, detail="Keyword review is no longer the active phase")
    return KeywordResultResponse(scan=ScanResponse(**scan), keywords=scan.get("keywords", []))


@app.post("/scans/{scan_id}/review", response_model=ReviewResponse)
def submit_scan_review(scan_id: str, request: ReviewRequest):
    """Validate and store the reviewed candidate list for the next phase."""
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan = scans_db[scan_id]
    if scan["status"] != ScanStatus.AWAITING_REVIEW:
        raise HTTPException(status_code=409, detail=f"Scan status is {scan['status']}, not awaiting_review")
    try:
        uploaded = clean_wordlist(request.uploaded_wordlist, request.uploaded_filename)
        merged = merge_wordlist(request.bundled_list, request.approved_keywords, uploaded)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not merged:
        raise HTTPException(status_code=400, detail="Review must produce at least one candidate")
    scan["review"] = {
        "approved_keywords": request.approved_keywords,
        "uploaded_wordlist": uploaded,
        "bundled_list": request.bundled_list,
        "delay": request.delay,
        "merged_wordlist": merged,
    }
    return ReviewResponse(scan=ScanResponse(**scan), merged_candidates=merged, estimate=estimate_scan(len(merged), request.delay))


@app.get("/scans/{scan_id}/results", response_model=ScanResultResponse)
def get_scan_results(scan_id: str, category: Optional[str] = None):
    """
    Get scan results with findings.

    Optional query parameter:
    - category: Filter by endpoint category (aligned, shadow, legacy, drift)
    """
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")

    scan = scans_db[scan_id]

    if scan["status"] != ScanStatus.COMPLETED:
        status_value = scan["status"].value if isinstance(scan["status"], ScanStatus) else scan["status"]
        raise HTTPException(status_code=400, detail=f"Scan status is {status_value}, not completed")

    findings = findings_db.get(scan_id, [])

    # Filter by category if requested
    if category:
        category_lower = category.lower()
        findings = [f for f in findings if f.category.value == category_lower]

    # Convert to response format
    finding_responses = [
        FindingResponse(
            method=f.method,
            path=f.path,
            host=f.host,
            category=f.category.value,
            documented=f.documented,
            confidence=f.confidence,
            sources=f.sources,
            source_count=f.source_count,
            status_codes=f.status_codes,
            primary_status=f.primary_status,
            version=f.version,
            target_url=scan["target_url"],
            evidence=[e.model_dump(mode="json") for finding in f.findings for e in finding.evidence],
        )
        for f in findings
    ]

    # Generate summary
    all_findings = findings_db.get(scan_id, [])
    summary = {
        "total": len(all_findings),
        "by_category": {
            "aligned": sum(1 for f in all_findings if f.category == EndpointCategory.ALIGNED),
            "shadow": sum(1 for f in all_findings if f.category == EndpointCategory.SHADOW),
            "legacy": sum(1 for f in all_findings if f.category == EndpointCategory.LEGACY),
            "drift": sum(1 for f in all_findings if f.category == EndpointCategory.DRIFT),
            "documented_not_observed": sum(1 for f in all_findings if f.category == EndpointCategory.DOCUMENTED_NOT_OBSERVED),
        },
        "high_risk_count": sum(1 for f in all_findings if f.category in [EndpointCategory.SHADOW, EndpointCategory.LEGACY]),
    }

    return ScanResultResponse(
        scan=ScanResponse(**scan),
        findings=finding_responses,
        summary=summary,
    )


@app.get("/scans")
def list_scans(limit: int = 10):
    """List recent scans."""
    scans = sorted(
        scans_db.values(),
        key=lambda s: s["created_at"],
        reverse=True
    )[:limit]

    return {"scans": [ScanResponse(**s) for s in scans]}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8080)
