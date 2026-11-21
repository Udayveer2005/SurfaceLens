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
from surfacelens.discovery.crawler import crawl
from surfacelens.discovery.http.probe import probe
from surfacelens.discovery.javascript.extractor import extract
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
        default=["http_probe"],
        description="Collectors to run: http_probe, js_extractor, crawler"
    )
    max_pages: int = Field(10, description="Max pages for crawler (if enabled)")
    delay: float = Field(0.1, description="Delay between probe requests in seconds (politeness)")
    verify_ssl: bool = Field(True, description="Verify SSL certificates")
    custom_headers: Dict[str, str] = Field(default_factory=dict, description="Custom headers to send with requests (e.g. Authorization)")


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ScanResponse(BaseModel):
    scan_id: str
    status: ScanStatus
    target_url: str
    created_at: datetime
    completed_at: Optional[datetime] = None
    total_findings: int = 0
    error: Optional[str] = None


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
    """
    Create a new scan job.

    The scan runs asynchronously in the background.
    Use GET /scans/{scan_id} to check status and retrieve results.
    """
    scan_id = str(uuid4())

    scan = {
        "scan_id": scan_id,
        "status": ScanStatus.PENDING,
        "target_url": request.target_url,
        "created_at": datetime.utcnow(),
        "completed_at": None,
        "total_findings": 0,
        "error": None,
        "request": request,
    }

    scans_db[scan_id] = scan

    # Run scan in background
    background_tasks.add_task(run_scan, scan_id, request)

    return ScanResponse(**scan)


def run_scan(scan_id: str, request: ScanRequest):
    """Background task to run the scan."""
    try:
        scans_db[scan_id]["status"] = ScanStatus.RUNNING

        # Collect findings from enabled collectors
        all_findings: List[Finding] = []

        if "http_probe" in request.collectors:
            all_findings.extend(probe(
                request.target_url,
                timeout=8.0,
                delay=request.delay,
                verify_ssl=request.verify_ssl,
                custom_headers=request.custom_headers or {},
            ))

        if "js_extractor" in request.collectors and request.target_url:
            host = urlsplit(request.target_url).netloc
            # Discover real JS bundles from the root page instead of guessing /static/app.js.
            js_urls = _discover_js_bundles(
                request.target_url,
                verify_ssl=request.verify_ssl,
                headers=request.custom_headers,
            )
            # Fall back to a small set of common paths if the page had no script tags.
            if not js_urls:
                fallback_paths = ["/static/app.js", "/bundle.js", "/js/app.js", "/assets/main.js", "/app.js"]
                for fp in fallback_paths:
                    js_urls.append(urljoin(request.target_url, fp))
            for js_url in js_urls:
                try:
                    r = httpx.get(
                        js_url,
                        timeout=8.0,
                        verify=request.verify_ssl,
                        follow_redirects=True,
                        headers=request.custom_headers or {},
                    )
                    if r.status_code == 200:
                        all_findings.extend(extract(r.text, host=host, asset=host, js_url=js_url))
                except Exception:
                    pass

        if "crawler" in request.collectors:
            all_findings.extend(crawl(
                request.target_url,
                max_pages=request.max_pages,
                verify_ssl=request.verify_ssl,
                custom_headers=request.custom_headers or {},
            ))

        # Correlate findings
        openapi_path = Path(request.openapi_file) if request.openapi_file else None
        correlated = correlate(all_findings, openapi_path)

        # Store results
        findings_db[scan_id] = correlated

        # Update scan status
        scans_db[scan_id].update({
            "status": ScanStatus.COMPLETED,
            "completed_at": datetime.utcnow(),
            "total_findings": len(correlated),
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
        raise HTTPException(status_code=400, detail=f"Scan status is {scan['status']}, not completed")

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
