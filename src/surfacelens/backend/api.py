"""
SurfaceLens Backend API

REST API for running scans and querying endpoint findings.
"""

import re
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlsplit
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, BackgroundTasks, Request, Response
from fastapi.responses import JSONResponse, FileResponse, PlainTextResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from surfacelens.correlation import correlate, CorrelatedFinding, EndpointCategory
from surfacelens.backend.review import build_deep_wordlist, clean_wordlist, estimate_scan, merge_wordlist
from surfacelens.openapi.spec import MAX_SPEC_BYTES, documented_endpoints, load_spec_text
from surfacelens.discovery.deep_scan import deep_scan
from surfacelens.discovery.keywords import extract_keywords
from surfacelens.discovery.recon import recon
from surfacelens.models import Finding, Source
from surfacelens.risk import RiskLevel, RiskScore
from surfacelens.backend.database import init_db, save_scan, load_scan, list_scans as db_list_scans, delete_scan as db_delete_scan, save_findings, load_findings
from surfacelens.backend.auth import (
    SESSION_COOKIE_NAME,
    SESSION_TTL_HOURS,
    authenticate_user,
    register_user,
    resolve_session,
    revoke_session,
)
from surfacelens.backend.report import generate_html_report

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
    openapi_file: Optional[str] = Field(None, description="Legacy local OpenAPI path")
    spec_content: Optional[str] = Field(None, description="Uploaded OpenAPI YAML/JSON content")
    spec_filename: Optional[str] = Field(None, description="Uploaded OpenAPI filename")
    spec_url: Optional[str] = Field(None, description="Explicit OpenAPI URL to fetch")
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
    STOPPED = "stopped"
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
    risk: Optional[dict] = None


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


class DeepScanRequest(BaseModel):
    concurrency: int = Field(5, ge=1, le=20)
    delay: float = Field(0.5, ge=0.0)
    max_requests: int = Field(5000, ge=1, le=100000)


class DeepScanProgressResponse(BaseModel):
    scan: ScanResponse
    progress: dict


class SignupRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=8, max_length=256)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=256)
    remember: bool = True


class UserResponse(BaseModel):
    user_id: str
    name: str
    email: str
    created_at: str


class AuthResponse(BaseModel):
    user: UserResponse
    token: str


# SQLite persistence layer and in-memory caches
init_db()
scans_db = {}
findings_db = {}


def _hydrate_db():
    """Populate in-memory cache with scans and findings stored in SQLite."""
    try:
        for s in db_list_scans(limit=1000):
            sid = s.get("scan_id")
            if sid:
                scans_db[sid] = s
                f_list = load_findings(sid)
                if f_list is not None:
                    findings_db[sid] = f_list
    except Exception:
        pass


_hydrate_db()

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


@app.get("/login", response_class=FileResponse)
@app.get("/login/", response_class=FileResponse)
def login_page():
    """Login page."""
    login_file = STATIC_DIR / "login.html"
    if not login_file.exists():
        raise HTTPException(status_code=404, detail="Login UI not found")
    return FileResponse(login_file)


@app.get("/signup", response_class=FileResponse)
@app.get("/signup/", response_class=FileResponse)
def signup_page():
    """Sign up page."""
    signup_file = STATIC_DIR / "signup.html"
    if not signup_file.exists():
        raise HTTPException(status_code=404, detail="Signup UI not found")
    return FileResponse(signup_file)


def _extract_session_token(request: Request) -> str | None:
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        return cookie_token
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip() or None
    return None


@app.post("/auth/signup", response_model=AuthResponse, status_code=201)
def auth_signup(payload: SignupRequest, response: Response):
    """Create a new user account and set a session cookie."""
    try:
        user, token = register_user(payload.name, payload.email, payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileExistsError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=SESSION_TTL_HOURS * 3600,
    )
    return AuthResponse(user=UserResponse(**user), token=token)


@app.post("/auth/login", response_model=AuthResponse)
def auth_login(payload: LoginRequest, response: Response):
    """Authenticate an existing user and set a session cookie."""
    result = authenticate_user(payload.email, payload.password, remember=payload.remember)
    if result is None:
        raise HTTPException(status_code=401, detail="Invalid email or password")

    user, token = result
    max_age = (SESSION_TTL_HOURS if payload.remember else 12) * 3600
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=max_age,
    )
    return AuthResponse(user=UserResponse(**user), token=token)


@app.post("/auth/logout")
def auth_logout(request: Request, response: Response):
    """Invalidate the active session and clear the session cookie."""
    token = _extract_session_token(request)
    revoke_session(token)
    response.delete_cookie(key=SESSION_COOKIE_NAME)
    return {"status": "logged_out"}


@app.get("/auth/me")
def auth_me(request: Request):
    """Return the currently authenticated user, or 401."""
    token = _extract_session_token(request)
    user = resolve_session(token)
    if user is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return {"authenticated": True, "user": UserResponse(**user)}


@app.get("/health")
def health():
    """Health check endpoint."""
    return {"status": "healthy"}


def _load_request_spec(request: ScanRequest) -> dict | None:
    sources = sum(bool(value) for value in (request.spec_content, request.spec_url, request.openapi_file))
    if sources > 1:
        raise HTTPException(status_code=400, detail="Provide only one OpenAPI source")
    try:
        if request.spec_content is not None:
            return load_spec_text(request.spec_content, request.spec_filename)
        if request.spec_url:
            parsed = urlsplit(request.spec_url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise ValueError("Spec URL must be an HTTP or HTTPS URL")
            response = httpx.get(request.spec_url, timeout=8.0, follow_redirects=False, verify=request.verify_ssl, headers=request.custom_headers or {})
            if response.status_code != 200:
                raise ValueError(f"Spec URL returned HTTP {response.status_code}")
            if len(response.content) > MAX_SPEC_BYTES:
                raise ValueError("OpenAPI specification exceeds the 5 MB limit")
            return load_spec_text(response.text, parsed.path)
        if request.openapi_file:
            content = Path(request.openapi_file).read_text(encoding="utf-8")
            return load_spec_text(content, request.openapi_file)
    except (OSError, httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return None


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

    spec_document = _load_request_spec(request)
    scan_id = str(uuid4())

    scan = {
        "scan_id": scan_id,
        "status": ScanStatus.PENDING,
        "phase": "recon",
        "target_url": request.target_url,
        "created_at": datetime.now(timezone.utc),
        "completed_at": None,
        "total_findings": 0,
        "error": None,
        "spec_loaded": spec_document is not None,
        "spec_document": spec_document,
        "recon_metadata": {},
        "keywords": [],
        "review": None,
        "deep_scan": {"requested": 0, "total": 0, "stopped": False, "terminal_status": None},
        "stop_requested": False,
        "generated_wordlist": [],
        "request": request,
    }

    scans_db[scan_id] = scan
    try:
        save_scan(scan_id, scan)
    except Exception:
        pass

    # Run scan in background
    background_tasks.add_task(run_scan, scan_id, request)

    return ScanResponse(**scan)


def run_scan(scan_id: str, request: ScanRequest):
    """Run only Phase 1 recon and pause for keyword review."""
    scan = scans_db[scan_id]
    try:
        scan["status"] = ScanStatus.RUNNING
        findings, metadata = recon(
            request.target_url,
            timeout=8.0,
            verify_ssl=request.verify_ssl,
            custom_headers=request.custom_headers or {},
            max_pages=request.max_pages,
        )
        findings_db[scan_id] = findings
        scan["keywords"] = extract_keywords(findings, metadata)
        scan.update({
            "status": ScanStatus.AWAITING_REVIEW,
            "phase": "recon",
            "completed_at": datetime.now(timezone.utc),
            "total_findings": len(findings),
            "recon_metadata": metadata,
            "spec_loaded": bool(scan.get("spec_document") or metadata.get("spec_detected")),
            "spec_endpoints": len(documented_endpoints(scan["spec_document"])) if scan.get("spec_document") else 0,
        })
    except Exception as e:
        scan.update({
            "status": ScanStatus.FAILED,
            "completed_at": datetime.now(timezone.utc),
            "error": str(e),
        })
    finally:
        try:
            save_scan(scan_id, scan)
            if scan_id in findings_db:
                save_findings(scan_id, findings_db[scan_id], phase=scan.get("phase", "recon"))
        except Exception:
            pass


def _ensure_scan_loaded(scan_id: str) -> None:
    """Ensure scan and findings are loaded into in-memory cache from SQLite."""
    if scan_id not in scans_db:
        db_scan = load_scan(scan_id)
        if db_scan:
            scans_db[scan_id] = db_scan
            f_list = load_findings(scan_id)
            if f_list is not None:
                findings_db[scan_id] = f_list


@app.get("/scans/{scan_id}", response_model=ScanResponse)
def get_scan(scan_id: str):
    """Get scan status and metadata."""
    _ensure_scan_loaded(scan_id)
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")

    return ScanResponse(**scans_db[scan_id])


@app.get("/scans/{scan_id}/recon", response_model=ReconResultResponse)
def get_recon_results(scan_id: str):
    """Return Phase 1 recon findings for review before deep scanning."""
    _ensure_scan_loaded(scan_id)
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan = scans_db[scan_id]
    if scan["phase"] != "recon":
        raise HTTPException(status_code=409, detail="Recon results are no longer the active phase")
    return ReconResultResponse(
        scan=ScanResponse(**scan),
        findings=[finding.model_dump(mode="json") if hasattr(finding, "model_dump") else finding for finding in findings_db.get(scan_id, [])],
        metadata=scan.get("recon_metadata", {}),
    )


@app.get("/scans/{scan_id}/keywords", response_model=KeywordResultResponse)
def get_scan_keywords(scan_id: str):
    """Return normalized keyword candidates from Phase 1 recon."""
    _ensure_scan_loaded(scan_id)
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan = scans_db[scan_id]
    if scan["phase"] != "recon":
        raise HTTPException(status_code=409, detail="Keyword review is no longer the active phase")
    return KeywordResultResponse(scan=ScanResponse(**scan), keywords=scan.get("keywords", []))


@app.post("/scans/{scan_id}/review", response_model=ReviewResponse)
def submit_scan_review(scan_id: str, request: ReviewRequest):
    """Validate and store the reviewed candidate list for the next phase."""
    _ensure_scan_loaded(scan_id)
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
    try:
        save_scan(scan_id, scan)
    except Exception:
        pass
    return ReviewResponse(scan=ScanResponse(**scan), merged_candidates=merged, estimate=estimate_scan(len(merged), request.delay))


def _run_deep_scan(scan_id: str, request: ScanRequest, deep_request: DeepScanRequest) -> None:
    scan = scans_db[scan_id]
    try:
        scan["status"] = ScanStatus.RUNNING
        scan["phase"] = "deep"
        merged = scan["review"]["merged_wordlist"]
        discovered = [finding.path for finding in findings_db.get(scan_id, []) if finding.path]
        # Extract spec-documented paths so they're prioritized for verification
        spec_paths: list[str] = []
        openapi_path = Path(request.openapi_file) if request.openapi_file else None
        spec_doc = scan.get("spec_document")
        if spec_doc:
            spec_paths = [path for _method, path in documented_endpoints(spec_doc)]
        generated = build_deep_wordlist(merged, discovered, spec_paths)
        scan["generated_wordlist"] = generated
        scan["deep_scan"] = {"requested": 0, "total": len(generated), "stopped": False, "terminal_status": None}

        def should_stop() -> bool:
            return bool(scan.get("stop_requested"))

        def update_progress(requested: int, total: int) -> None:
            scan["deep_scan"].update({"requested": requested, "total": total})

        raw_findings, telemetry = deep_scan(
            request.target_url,
            generated,
            timeout=8.0,
            delay=deep_request.delay,
            verify_ssl=request.verify_ssl,
            custom_headers=request.custom_headers or {},
            concurrency=deep_request.concurrency,
            max_requests=deep_request.max_requests,
            stop_requested=should_stop,
            progress=update_progress,
        )
        recon_findings = findings_db.get(scan_id, [])
        tested_paths = set(generated[:deep_request.max_requests])
        alive_tested_paths = {f.path for f in raw_findings}
        # Prune JS-only findings that were explicitly tested in deep scan but returned 404
        filtered_recon = [
            f for f in recon_findings
            if not (f.source == Source.JAVASCRIPT and f.path in tested_paths and f.path not in alive_tested_paths)
        ]
        all_findings = filtered_recon + raw_findings
        findings_db[scan_id] = correlate(all_findings, openapi_path, scan.get("spec_document"))
        scan["deep_scan"].update(telemetry)
        scan["status"] = ScanStatus.STOPPED if telemetry["stopped"] else ScanStatus.COMPLETED
        scan["completed_at"] = datetime.now(timezone.utc)
        scan["total_findings"] = len(findings_db[scan_id])
    except Exception as exc:
        scan.update({"status": ScanStatus.FAILED, "completed_at": datetime.now(timezone.utc), "error": str(exc)})
    finally:
        try:
            save_scan(scan_id, scan)
            if scan_id in findings_db:
                save_findings(scan_id, findings_db[scan_id], phase="deep")
        except Exception:
            pass


@app.post("/scans/{scan_id}/deep", response_model=ScanResponse)
def start_deep_scan(scan_id: str, request: DeepScanRequest, background_tasks: BackgroundTasks):
    """Start Phase 2 enumeration from the saved review wordlist."""
    _ensure_scan_loaded(scan_id)
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan = scans_db[scan_id]
    if scan["status"] not in (ScanStatus.AWAITING_REVIEW, ScanStatus.FAILED) or not scan.get("review"):
        raise HTTPException(status_code=409, detail="A saved keyword review is required before deep scanning")
    scan["stop_requested"] = False
    scan["status"] = ScanStatus.AWAITING_REVIEW  # reset so _run_deep_scan can proceed
    req_obj = scan["request"]
    if isinstance(req_obj, dict):
        req_obj = ScanRequest(**req_obj)
        scan["request"] = req_obj
    background_tasks.add_task(_run_deep_scan, scan_id, req_obj, request)
    return ScanResponse(**scan)


@app.post("/scans/{scan_id}/stop", response_model=ScanResponse)
def stop_deep_scan(scan_id: str):
    """Request a running deep scan to stop at its next safe boundary."""
    _ensure_scan_loaded(scan_id)
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan = scans_db[scan_id]
    if scan["phase"] != "deep" or scan["status"] != ScanStatus.RUNNING:
        raise HTTPException(status_code=409, detail="No deep scan is running")
    scan["stop_requested"] = True
    try:
        save_scan(scan_id, scan)
    except Exception:
        pass
    return ScanResponse(**scan)


@app.get("/scans/{scan_id}/progress", response_model=DeepScanProgressResponse)
def get_deep_scan_progress(scan_id: str):
    _ensure_scan_loaded(scan_id)
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan = scans_db[scan_id]
    return DeepScanProgressResponse(scan=ScanResponse(**scan), progress=scan.get("deep_scan", {}))


@app.get("/scans/{scan_id}/wordlist", response_class=PlainTextResponse)
def download_generated_wordlist(scan_id: str):
    _ensure_scan_loaded(scan_id)
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    wordlist = scans_db[scan_id].get("generated_wordlist", [])
    if not wordlist:
        raise HTTPException(status_code=409, detail="Deep scan wordlist is not available")
    return PlainTextResponse("\n".join(wordlist), headers={"Content-Disposition": "attachment; filename=surfacelens-wordlist.txt"})


@app.get("/scans/{scan_id}/results", response_model=ScanResultResponse)
def get_scan_results(scan_id: str, category: Optional[str] = None):
    """
    Get scan results with findings.

    Optional query parameter:
    - category: Filter by endpoint category (aligned, shadow, legacy, drift)
    """
    _ensure_scan_loaded(scan_id)
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")

    scan = scans_db[scan_id]

    if scan["status"] not in (ScanStatus.COMPLETED, ScanStatus.STOPPED):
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
            evidence=[e.model_dump(mode="json") if hasattr(e, "model_dump") else e for finding in f.findings for e in getattr(finding, "evidence", [])],
            risk=f.risk.model_dump(mode="json") if f.risk else None,
        )
        for f in findings
    ]

    # Generate summary
    all_findings = findings_db.get(scan_id, [])
    high_risk_calc = sum(1 for f in all_findings if f.risk and f.risk.level in (RiskLevel.CRITICAL, RiskLevel.HIGH))
    summary = {
        "total": len(all_findings),
        "by_category": {
            "aligned": sum(1 for f in all_findings if f.category == EndpointCategory.ALIGNED),
            "shadow": sum(1 for f in all_findings if f.category == EndpointCategory.SHADOW),
            "legacy": sum(1 for f in all_findings if f.category == EndpointCategory.LEGACY),
            "drift": sum(1 for f in all_findings if f.category == EndpointCategory.DRIFT),
            "documented_not_observed": sum(1 for f in all_findings if f.category == EndpointCategory.DOCUMENTED_NOT_OBSERVED),
        },
        "by_risk": {
            "critical": sum(1 for f in all_findings if f.risk and f.risk.level == RiskLevel.CRITICAL),
            "high": sum(1 for f in all_findings if f.risk and f.risk.level == RiskLevel.HIGH),
            "medium": sum(1 for f in all_findings if f.risk and f.risk.level == RiskLevel.MEDIUM),
            "low": sum(1 for f in all_findings if f.risk and f.risk.level == RiskLevel.LOW),
            "info": sum(1 for f in all_findings if f.risk and f.risk.level == RiskLevel.INFO),
        },
        "high_risk_count": high_risk_calc if high_risk_calc > 0 else sum(1 for f in all_findings if f.category in [EndpointCategory.SHADOW, EndpointCategory.LEGACY]),
    }

    return ScanResultResponse(
        scan=ScanResponse(**scan),
        findings=finding_responses,
        summary=summary,
    )


@app.get("/scans/{scan_id}/report", response_class=HTMLResponse)
def get_scan_report(scan_id: str):
    """
    Generate and view/download an executive HTML security report for a completed scan.
    """
    result = get_scan_results(scan_id)
    scan = scans_db[scan_id]
    findings_data = [f.model_dump(mode="json") for f in result.findings]
    summary_data = result.summary

    html_content = generate_html_report(scan, findings_data, summary_data)
    return HTMLResponse(content=html_content)


@app.delete("/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: str):
    """Delete one scan and all of its findings from memory and database."""
    _ensure_scan_loaded(scan_id)
    if scan_id not in scans_db and load_scan(scan_id) is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    scans_db.pop(scan_id, None)
    findings_db.pop(scan_id, None)
    try:
        db_delete_scan(scan_id)
    except Exception:
        pass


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
