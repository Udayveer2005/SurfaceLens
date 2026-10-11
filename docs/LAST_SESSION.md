# SurfaceLens: Last Session State

**Last Updated:** 2026-10-11

## Current Branch
- `feature/openapi-correlation` (ready for PR)

## Recent Work Completed

### Session 2: OpenAPI Parser + Correlation Engine (JUST COMPLETED)
**Branch:** feature/openapi-correlation

**What was built:**
1. **OpenAPI Parser** (`src/surfacelens/openapi/`)
   - Parses OpenAPI 3.x YAML specifications
   - Extracts documented (method, path) pairs
   - Provides ground truth for comparison
   - 7 unit tests, all passing

2. **Correlation Engine** (`src/surfacelens/correlation/`)
   - Merges findings from all 3 discovery collectors
   - Compares against OpenAPI spec
   - Classifies endpoints into categories:
     - ALIGNED ✅ (documented + observed)
     - SHADOW ⚠️ (undocumented, high risk)
     - LEGACY ⚠️ (versioned like v1/v2)
     - DRIFT ⚠️ (differs from spec)
     - DOCUMENTED_NOT_OBSERVED ℹ️ (in spec but not found)
   - Tracks confidence (increases with multiple sources)
   - 11 integration + 11 unit tests, all passing

**Test Results:**
- **All 67 tests passing** ✅
- Validated against ground-truth.md
- Every classification category tested and working

**Files Added:**
- `src/surfacelens/openapi/parser.py`
- `src/surfacelens/correlation/models.py`
- `src/surfacelens/correlation/correlator.py`
- `tests/unit/test_openapi_parser.py`
- `tests/unit/test_correlation.py`
- `tests/integration/test_correlation.py`
- `docs/correlation.md`

**Files Modified:**
- `README.md` (added correlation section with examples)
- `docs/PROJECT_CONTEXT.md` (updated status)

---

### Session 1: Playwright Web Crawler (MERGED)
**Branch:** feature/playwright-crawler → main

- Dynamic browser-based endpoint discovery
- Intercepts network requests from JavaScript execution
- 9 integration + 2 unit tests, all passing
- Full documentation in docs/crawler.md

---

### Foundation (MERGED)
- HTTP probe collector
- JavaScript extractor
- Finding data model
- Docker test target with ground-truth

---

## What's Built (Complete Pipeline Components)

### ✅ Discovery Stage (ALL 3 COLLECTORS WORKING)
1. **HTTP Probe** - Systematic endpoint validation
2. **JavaScript Extractor** - Static code analysis
3. **Playwright Crawler** - Dynamic browser discovery

### ✅ Correlation & Classification Stage (WORKING!)
4. **OpenAPI Parser** - Extract documented endpoints from spec
5. **Correlation Engine** - Merge findings and classify endpoints
   - Merges findings from all sources
   - Compares against OpenAPI
   - Assigns categories (ALIGNED, SHADOW, LEGACY, DRIFT)
   - Calculates confidence scores

### ❌ Not Built Yet
- Risk scoring (numeric risk scores)
- Graph database
- Backend API
- Dashboard UI

---

## Pipeline Status

```
discover ✅ → normalize ✅ → correlate ✅ → classify ✅ → score ❌ → dashboard ❌
```

**The core intelligence is DONE!** SurfaceLens can now:
- Discover endpoints from 3 different angles
- Compare them to the official spec
- Flag shadow APIs, legacy versions, and drift

---

## Example Output

```bash
$ python -m surfacelens.correlation.correlator http://localhost:8000 openapi.yaml

Correlated 17 endpoints:

ALIGNED                   GET    /api/users          (sources: 3, status: 200)
ALIGNED                   GET    /api/orders         (sources: 3, status: 200)
SHADOW                    GET    /api/internal/config (sources: 1, status: 200)  ⚠️
SHADOW                    GET    /api/admin/debug    (sources: 1, status: 401)  ⚠️
LEGACY                    GET    /api/v1/users       (sources: 1, status: 200)  ⚠️
DOCUMENTED_NOT_OBSERVED   GET    /api/reports        (sources: 0, status: None) ℹ️
```

---

## Key Achievements This Session

1. **Classification works perfectly** - All ground-truth test cases pass
2. **Multi-source correlation** - Findings from 3 collectors merge correctly
3. **Confidence scoring** - More sources = higher confidence
4. **OpenAPI comparison** - Can now say "documented" vs "shadow"
5. **Production-ready output** - CorrelatedFinding model has everything needed for reporting

---

## Next Steps (Priority Order)

### Option 1: Backend API (Recommended)
**Why:** Makes the tool actually usable by other systems
- REST API to run scans
- Store/retrieve scan results
- Query endpoints by category
- JSON output for automation

### Option 2: Risk Scoring
**Why:** Adds numeric severity (1-10 scale)
- SHADOW with /admin/ = 10 (critical)
- LEGACY with v1 = 6 (medium)
- ALIGNED = 1 (info only)

### Option 3: Dashboard
**Why:** Visual interface to see shadow APIs
- Web UI to view scan results
- Filter by category
- Show evidence and sources
- Risk heatmap

### Option 4: Multi-Collector Integration Script
**Why:** Right now you run 3 collectors separately
- Single command that runs all 3
- Automatically correlates results
- Outputs final report

---

## Notes

- **Core pipeline is complete** - The hard part (correlation/classification) is done
- **All ground-truth cases validated** - Classification logic is correct
- **67 tests passing** - Coverage is solid
- **Ready for backend/UI work** - The intelligence layer exists

The tool can now legitimately say "I found a shadow API" with evidence and confidence. That's the whole value prop working.
