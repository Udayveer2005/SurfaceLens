# SurfaceLens

API endpoint discovery and shadow API detection tool.

## Overview
SurfaceLens discovers API endpoints on an authorized target, compares them with official documentation (OpenAPI), and flags suspicious ones (shadow, legacy, drifted) with evidence.

**Status**: Early development - discovery collectors are working, correlation/classification stages not yet built.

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

### Pipeline Stages (❌ Not Built Yet)
- Risk scoring (numeric 1-10 formula)
- Graph database visualization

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

### Run Tests
```bash
pytest -v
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
- [Crawler Guide](docs/crawler.md) - Playwright crawler documentation
- [Correlation & Classification](docs/correlation.md) - How endpoints are classified
- [Backend API Guide](docs/backend-api.md) - REST API documentation and examples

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
- ✅ Parse OpenAPI specifications
- ✅ Correlate findings from multiple sources
- ✅ Classify endpoints as ALIGNED, SHADOW, LEGACY, or DRIFT
- ✅ Return standardized Finding and CorrelatedFinding objects
- ✅ Validate against Docker test target
- ✅ Extract versions from paths (v1, v2, etc.)
- ✅ Keep evidence on all findings
- ✅ All 67 tests passing

### What Doesn't Work Yet
- ❌ Risk scoring (numeric scores per endpoint)
- ❌ Persistence/storage
- ❌ Backend API
- ❌ Dashboard/UI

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
