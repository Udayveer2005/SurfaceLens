# SurfaceLens

API endpoint discovery and shadow API detection tool.

## Overview
SurfaceLens discovers API endpoints on an authorized target, compares them with official documentation (OpenAPI), and flags suspicious ones (shadow, legacy, drifted) with evidence.

**Status**: MVP complete — Two-phase discovery (Recon + Deep Scan), OpenAPI correlation, explainable exposure risk scoring, SQLite persistence, executive HTML reporting, and Web Dashboard are working and verified against ground truth.

## Features

### Discovery Collectors (✅ Working)
1. **HTTP Probe** - Systematic endpoint validation
   - Tests paths and returns status codes
   - Keeps 401/403 (protected), skips 404
   - Fast enumeration of known patterns

2. **JavaScript Extractor** - Static analysis of JS code
   - Extracts API paths from JavaScript files
   - Handles variable concatenation
   - Finds endpoints even if server is down

3. **Playwright Crawler** - Dynamic browser-based discovery
   - Runs real browser with JavaScript execution
   - Captures AJAX/fetch calls
   - Triggers interactions (clicks, scrolls)
   - Best for modern SPAs

### Correlation & Classification (✅ Working)
4. **OpenAPI Parser** - Extract documented endpoints from spec
   - Parses OpenAPI 3.x YAML files
   - Provides ground truth for comparison

5. **Correlation Engine** - Merge and classify findings
   - Merges findings from all collectors
   - Compares against OpenAPI spec
   - Classifies as: ALIGNED, SHADOW, LEGACY, DRIFT
   - Increases confidence with multiple sources

### Backend API & Web Dashboard (✅ Working)
6. **REST API & Web Dashboard** - Run scans and visualize findings
   - Modern, responsive cyber-security dark UI served at `http://localhost:8080/dashboard`
   - Real-time KPI stat cards: Shadow APIs, Legacy endpoints, Spec Alignment, and Gaps
   - Interactive Chart.js donut and multi-source collector synergy charts
   - Searchable, filterable findings table with evidence inspection drawer
   - One-click scan launcher modal with progress indicator
   - Asynchronous scan execution via REST endpoints (`/scans`)
   - Interactive OpenAPI documentation at `http://localhost:8080/docs`

### Risk Prioritization, Persistence & Reporting (✅ Working)
7. **Explainable Exposure Risk Scoring** - Deterministic 0–100 exposure score
   - Classifies exposure as CRITICAL, HIGH, MEDIUM, LOW, or INFO
   - Attaches human-readable contributing reasons (e.g., undocumented, sensitive path, 401 auth damping, benign utility damping)
8. **SQLite Persistence & Executive HTML Reports**
   - Persists scan history, review wordlists, and findings across restarts (`surfacelens.db`)
   - One-click self-contained printable HTML security report (`/scans/{scan_id}/report`)

### Pipeline Architecture
```text
Target + Optional OpenAPI Spec
  └─► Phase 1 Recon (HTTP / JS Extractor / Playwright Crawler)
        └─► Human Keyword & Wordlist Review
              └─► Phase 2 Bounded Deep Scan (Catch-all & Dead-JS Pruning)
                    └─► Normalization & OpenAPI Correlation (ALIGNED/SHADOW/LEGACY/DRIFT/GAP)
                          └─► Explainable Exposure Risk Scoring (0–100 + Reasons)
                                └─► SQLite Persistence + Web Dashboard + HTML Report
```

## Quick Start

### Prerequisites
- Python 3.11+
- Docker (for test target)
- Playwright browsers

### Installation
```bash
# Clone and setup
git clone <repo-url>
cd SurfaceLens
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\activate on Windows

# Install dependencies
pip install -r requirements.txt
playwright install chromium

# Run test target
cd test-environment/api-target
docker-compose up -d
```

### Run Discovery
```bash
# HTTP Probe
python -m surfacelens.discovery.http.probe http://localhost:8000

# JavaScript Extractor
python -m surfacelens.discovery.javascript.extractor http://localhost:8000/static/app.js

# Playwright Crawler
python -m surfacelens.discovery.crawler.crawler http://localhost:8000

# Full Pipeline: Discover + Correlate + Classify
python -m surfacelens.correlation.correlator http://localhost:8000 test-environment/api-target/openapi.yaml

# Start REST API Server
python -m uvicorn surfacelens.backend.api:app --host 0.0.0.0 --port 8080
```

**Example Output:**
```
ALIGNED                   GET    /api/users          (sources: 3, status: 200)
SHADOW                    GET    /api/internal/config (sources: 1, status: 200)
LEGACY                    GET    /api/v1/users       (sources: 1, status: 200)
DOCUMENTED_NOT_OBSERVED   GET    /api/reports        (sources: 0, status: None)
```

### Run Ground-Truth Evaluation
```bash
# Run full pipeline evaluation against docs/ground-truth.md
python scripts/evaluate_ground_truth.py

# Run all unit + integration tests
pytest tests/unit tests/integration -v
```

## Project Structure
```
surfacelens/
├── src/surfacelens/
│   ├── models/
│   │   └── finding.py         # Core data model
│   ├── discovery/
│   │   ├── http/              # HTTP probe collector
│   │   ├── javascript/        # JS extractor
│   │   └── crawler/           # Playwright crawler
│   └── utils/
│       └── paths.py           # Path normalization
├── tests/
│   ├── unit/
│   └── integration/
├── test-environment/
│   └── api-target/            # Docker test target
└── docs/
    ├── PROJECT_CONTEXT.md     # Team rules and decisions
    ├── ground-truth.md        # Expected results for validation
    └── crawler.md             # Crawler documentation
```

## Documentation
- [Project Context](docs/PROJECT_CONTEXT.md) - Read this first! Team rules, ownership, decisions
- [Ground Truth](docs/ground-truth.md) - Expected results for test target
- [Evaluation & Accuracy](docs/evaluation.md) - Ground-truth benchmark table and FP/FN analysis
- [Demo Script](docs/demo.md) - End-to-end 3-minute walkthrough
- [Crawler Guide](docs/crawler.md) - Playwright crawler documentation
- [Correlation & Classification](docs/correlation.md) - How endpoints are classified
- [Backend API Guide](docs/backend-api.md) - REST API documentation and examples
- [Testing Guide](docs/TESTING_GUIDE.md) - Unit, integration, and dashboard test instructions

## Endpoint Categories

SurfaceLens classifies discovered endpoints into:

- **ALIGNED** ✅ - Documented in OpenAPI spec and observed live (low risk)
- **SHADOW** ⚠️ - Undocumented endpoint that exists (high risk - unreviewed API surface)
- **LEGACY** ⚠️ - Undocumented versioned endpoint like `/api/v1/*` (medium risk)
- **DRIFT** ⚠️ - Exists but differs from spec (medium risk - spec outdated)
- **DOCUMENTED_NOT_OBSERVED** ℹ️ - In spec but not found live (info - incomplete implementation)

## Development Rules
1. **Never commit to main** - Always use feature branches
2. **Test against ground-truth** - Validate results against `docs/ground-truth.md`
3. **Stay in your folders** - Check ownership in PROJECT_CONTEXT.md
4. **Maintain the Finding contract** - Don't change `finding.py` without team approval
5. **Add tests** - Every new module needs tests

## Current Capabilities

### What Works
- ✅ Discover endpoints via HTTP probe, JS extraction, and browser crawling
- ✅ Parse OpenAPI specifications (YAML and JSON)
- ✅ Correlate findings from multiple sources with granular verification confidence
- ✅ Classify endpoints as ALIGNED, SHADOW, LEGACY, DRIFT, or DOCUMENTED_NOT_OBSERVED
- ✅ Deterministic 0–100 exposure risk scoring with plain-language reasons
- ✅ SQLite scan persistence across backend restarts
- ✅ Dark-mode Web Dashboard (`/dashboard`) and Executive HTML Report export (`/scans/{id}/report`)
- ✅ Automated ground-truth evaluation (`scripts/evaluate_ground_truth.py`) and 175 passing tests

### Optional Future Enhancements
- ⏭️ NetworkX graph visualization (`src/surfacelens/graph/`)
- ⏭️ Multi-method (`POST`/`DELETE`) safe probing or `OPTIONS`/`Allow` inspection

## Collector Comparison

| Collector | Speed | Coverage | Use Case |
|-----------|-------|----------|----------|
| HTTP Probe | Fast | Known paths only | Systematic validation |
| JS Extractor | Very Fast | Static code references | Offline analysis |
| Playwright Crawler | Slow | Frontend-triggered only | Dynamic SPAs |

**Best practice**: Use all three together for comprehensive discovery.

## Contributing
See [PROJECT_CONTEXT.md](docs/PROJECT_CONTEXT.md) for team structure and workflow.

## License
[License TBD]
