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

### Pipeline Stages (❌ Not Built Yet)
- OpenAPI comparison
- Correlation (merge findings from multiple sources)
- Classification (shadow/legacy/drift detection)
- Risk scoring
- Graph database
- Backend API
- Dashboard UI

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

## Development Rules
1. **Never commit to main** - Always use feature branches
2. **Test against ground-truth** - Validate results against `docs/ground-truth.md`
3. **Stay in your folders** - Check ownership in PROJECT_CONTEXT.md
4. **Maintain the Finding contract** - Don't change `finding.py` without team approval
5. **Add tests** - Every new module needs tests

## Current Capabilities

### What Works
- ✅ Discover endpoints via HTTP probe, JS extraction, and browser crawling
- ✅ Return standardized Finding objects
- ✅ Validate against Docker test target
- ✅ Extract versions from paths (v1, v2, etc.)
- ✅ Keep evidence on all findings

### What Doesn't Work Yet
- ❌ OpenAPI comparison (can't detect documented vs shadow yet)
- ❌ Multi-source correlation
- ❌ Shadow API classification
- ❌ Risk scoring
- ❌ Persistence/storage
- ❌ API/Dashboard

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
