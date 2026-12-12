# SurfaceLens: Project Context

Read this first. It is the single source of truth for people and AI agents.

## Purpose
SurfaceLens discovers API endpoints on an authorized target, compares them with the
official documentation (OpenAPI), and flags suspicious ones (shadow, legacy, drifted)
with evidence. It is a visibility tool, NOT a vulnerability scanner.

## Pipeline
discover -> normalize -> correlate -> classify -> score -> graph/backend/dashboard

## Rules (non-negotiable)
1. Every collector outputs `Finding` objects (src/surfacelens/models/finding.py).
2. Keep evidence on every finding. A label must be explainable.
3. Keep single-source findings; confidence rises with independent sources.
4. OpenAPI is optional input. `documented=None` means "no inventory", not "undocumented".
5. Unknown stays unknown. Never guess environment or intent.
6. Only scan authorized targets. Default: the local Docker target on localhost:8000.
7. No AI/LLM features inside the pipeline until the MVP works.
8. Nobody commits directly to `main`. Issue -> branch -> PR -> review -> merge.

## Ownership (stay in your folders)
| Person | Folders |
|---|---|
| Member 1 | src/surfacelens/discovery/ |
| Member 2 | openapi/, normalization/, correlation/, classification/, risk/ |
| Member 3 | backend/, graph/, dashboard/ |

Shared (change only by PR approved by all three): models/finding.py, utils/,
docs/ground-truth.md, test-environment/, requirements.txt, pyproject.toml.

## The Finding contract
Fields: asset, host, path, method, source, status, timestamp, environment,
version, documented, evidence[].
- Safe change: adding a new field WITH a default.
- Breaking change (needs all three approvals): rename, remove, or change a type.
- Planned additions, pending team approval: `confidence` (float|None), `scan_id` (str|None).
- Conclusions (shadow, risk score) do NOT belong on Finding. Correlation (Member 2)
  defines its own model for merged results.

## Key decisions and why
- Probe skips 404 but KEEPS 401/403: protected still means it exists.
- Probe does not follow redirects: a redirect is evidence.
- Connection errors are not swallowed: a down target must not look like "no endpoints".
- FastAPI auto-docs are OFF in the test target: openapi.yaml is the official inventory.
- Paths are normalized (lowercase, no query, no trailing slash) before comparing.
  Caveat: real servers can be case-sensitive; add a test case for this.

## Current status (be honest)
Done: repo, Finding model, path helpers, Docker test target, ground-truth, HTTP probe, 
JavaScript extractor, Playwright crawler, OpenAPI parser, correlation engine, classification, 
backend REST API, web dashboard UI, tests.

**Discovery collectors (all 3 working):**
- HTTP probe (systematic enumeration)
- JS extractor (static analysis)
- Playwright crawler (dynamic browser-based discovery)

**Correlation & Classification (WORKING):**
- OpenAPI parser extracts documented endpoints
- Correlation engine merges findings from all sources
- Classifies endpoints: ALIGNED, SHADOW, LEGACY, DRIFT, DOCUMENTED_NOT_OBSERVED
- All ground-truth.md test cases validated ✅

**Backend API & Web Dashboard (WORKING):**
- REST API with FastAPI (`/scans`, `/scans/{id}/results`)
- Interactive Swagger documentation at `/docs`
- Modern, responsive Dark-mode Web Dashboard at `/dashboard`
- Interactive Donut and Collector Agreement Charts
- All 175 project tests passing ✅

**Risk Prioritization & Scoring (Phase 6 DONE):**
- Deterministic 0-100 exposure risk scoring engine (`src/surfacelens/risk/`)
- Categorical levels: CRITICAL, HIGH, MEDIUM, LOW, INFO
- 100% explainable contributing factor lists on every finding
- Benign utility damping (health checks & specs score low)
- Risk badges and modal inspector integration in Web Dashboard

**SQLite Persistence & Scan History (Phase 7 DONE):**
- Persistent SQLite storage (`src/surfacelens/backend/database.py`)
- Automatic JSON blob serialization and deserialization of scan metadata and findings
- Scan history and findings persist across server restarts
- Cascading scan deletion across database and in-memory caches

**Executive HTML Report Export (Phase 8 DONE):**
- Self-contained, printable HTML security report (`src/surfacelens/backend/report.py`)
- Executive summary, risk score breakdown, endpoint inventory, and evidence detail
- One-click "📄 Report" button in Web Dashboard and `/scans/{id}/report` endpoint

**Evaluation, Regression & Demo (Phase 9 DONE):**
- Automated ground-truth benchmark (`scripts/evaluate_ground_truth.py`) and end-to-end regression suite (`tests/integration/test_ground_truth_regression.py`)
- Found vs. expected accuracy table (15/17 overall, 15/15 on GET/exclusion checks) and FP/FN analysis in `docs/evaluation.md`
- 3-minute end-to-end walkthrough in `docs/demo.md`

Not built: NetworkX graph database / graph view (optional).

## Testing
- Answer key: docs/ground-truth.md. Compare results against it.
- Run `pytest`. Integration tests skip when the Docker target is down.
- Every new module needs at least one test.

## Working with AI agents
- Paste this file, finding.py, and your task into a new chat. One task per chat.
- Do not let an agent edit files outside your folders or change finding.py.
- Review AI code like a teammate's. Run tests and check ground-truth.md.
- If a decision changes, update this file in the same PR.