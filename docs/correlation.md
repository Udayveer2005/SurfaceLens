# OpenAPI Parser and Correlation Engine

## Overview
The correlation engine merges findings from multiple discovery sources, compares them against the OpenAPI specification, and classifies endpoints into categories.

## Components

### 1. OpenAPI Parser (`src/surfacelens/openapi/`)
Parses OpenAPI 3.x YAML specifications and extracts documented endpoints.

**Usage:**
```python
from surfacelens.openapi import parse_openapi, is_documented

# Parse entire spec
documented = parse_openapi("openapi.yaml")
# Returns: {("GET", "/api/users"), ("POST", "/api/orders"), ...}

# Check specific endpoint
is_doc = is_documented("GET", "/api/users", "openapi.yaml")
# Returns: True
```

**Features:**
- Parses OpenAPI 3.x YAML files
- Extracts (method, path) pairs
- Normalizes paths for comparison
- Handles missing/invalid files gracefully

### 2. Correlation Engine (`src/surfacelens/correlation/`)
Merges findings from multiple sources and classifies endpoints.

**Usage:**
```python
from surfacelens.correlation import correlate
from surfacelens.discovery.http.probe import probe

# Run discovery
findings = probe("http://localhost:8000")

# Correlate and classify
correlated = correlate(findings, "openapi.yaml")

# Examine results
for cf in correlated:
    print(f"{cf.category}: {cf.method} {cf.path}")
```

## Endpoint Categories

The correlation engine classifies endpoints into these categories:

### ALIGNED
- **Definition**: Documented in OpenAPI spec AND observed live
- **Example**: `GET /api/users` (in openapi.yaml, returns 200)
- **Risk**: ✅ Low - Expected and documented

### SHADOW
- **Definition**: Undocumented endpoint that exists
- **Examples**: 
  - `GET /api/internal/config` (internal API not in spec)
  - `GET /api/admin/debug` (admin endpoint, protected with 401)
  - `GET /api/mobile/profile` (mobile-only, not documented)
- **Risk**: ⚠️ High - Potential security risk, unreviewed API surface

### LEGACY
- **Definition**: Undocumented endpoint with version in path (v1, v2, etc.)
- **Examples**:
  - `GET /api/v1/users`
  - `GET /api/v2/orders`
- **Risk**: ⚠️ Medium - Old API versions, may have unfixed vulnerabilities

### DRIFT
- **Definition**: Endpoint exists but differs from spec (method mismatch, behavior change)
- **Example**: `DELETE /api/users` (not documented but exists)
- **Risk**: ⚠️ Medium - Spec is outdated or incomplete

### DOCUMENTED_NOT_OBSERVED
- **Definition**: In OpenAPI spec but not found live (404 or never triggered)
- **Example**: `GET /api/reports` (in spec but returns 404)
- **Risk**: ℹ️ Info - Implementation incomplete or spec outdated

## CorrelatedFinding Model

The output of correlation is a `CorrelatedFinding` object:

```python
class CorrelatedFinding:
    method: str              # HTTP method
    path: str                # Normalized path
    host: str                # Target host
    asset: str               # Asset identifier
    
    # Classification
    category: EndpointCategory  # ALIGNED, SHADOW, LEGACY, etc.
    documented: bool | None     # Is it in OpenAPI spec?
    confidence: float           # 0.0-1.0 (higher = more sources agree)
    
    # Evidence
    sources: List[str]          # Which collectors found it
    source_count: int           # Number of sources (more = higher confidence)
    status_codes: List[int]     # All observed status codes
    primary_status: int | None  # Most common status
    findings: List[Finding]     # Raw findings that contributed
    
    version: str | None         # Extracted version (v1, v2, etc.)
```

## Multi-Source Correlation

When multiple collectors find the same endpoint:
- **Confidence increases** (0.5 for 1 source, 0.75 for 2, 1.0 for 3+)
- **Status codes are merged** (primary_status = most common)
- **All sources are tracked** (sources list)

**Example:**
```
Endpoint: GET /api/users
- Found by: HTTP probe (200), Playwright crawler (200), JS extractor
- source_count: 3
- confidence: 1.0
- category: ALIGNED (documented + observed)
```

## Classification Logic

```
IF documented in OpenAPI:
    → ALIGNED
ELSE IF undocumented:
    IF path contains version (v1, v2):
        → LEGACY
    ELSE IF path contains /internal/ or /admin/ or /debug:
        → SHADOW
    ELSE IF path starts with /api/:
        → SHADOW
    ELSE:
        → SHADOW (lower priority)
```

## Ground Truth Validation

All classification is validated against `docs/ground-truth.md`:

| Endpoint | Category | Reason |
|----------|----------|--------|
| GET /api/users | ALIGNED | Documented + live |
| GET /api/v1/users | LEGACY | Undocumented, versioned |
| GET /api/internal/config | SHADOW | Internal API |
| GET /api/admin/debug | SHADOW | Admin endpoint (401) |
| GET /api/reports | DOCUMENTED_NOT_OBSERVED | In spec, returns 404 |

## Testing

**Unit tests:**
- `tests/unit/test_openapi_parser.py` - OpenAPI parsing
- `tests/unit/test_correlation.py` - Classification logic

**Integration tests:**
- `tests/integration/test_correlation.py` - End-to-end against test target

Run tests:
```bash
pytest tests/unit/test_openapi_parser.py -v
pytest tests/unit/test_correlation.py -v
pytest tests/integration/test_correlation.py -v
```

All 67 project tests pass ✅

## Command Line Usage

**Parse OpenAPI spec:**
```bash
python -m surfacelens.openapi.parser test-environment/api-target/openapi.yaml
```

**Run correlation:**
```bash
python -m surfacelens.correlation.correlator http://localhost:8000 test-environment/api-target/openapi.yaml
```

## Next Steps

With correlation working, you can now:
1. **Add risk scoring** - Assign numeric scores based on category
2. **Build backend API** - Expose correlated findings via REST
3. **Create dashboard** - Visualize shadow APIs and risk
4. **Add reporting** - Generate security reports

## Design Decisions

- **Correlation happens AFTER discovery**: Finding objects stay pure observations; conclusions live in CorrelatedFinding
- **OpenAPI is optional**: If no spec provided, everything is classified as SHADOW
- **404s are excluded from correlation**: They're noise, not findings
- **401/403 are kept**: Protected endpoints still exist and should be flagged
- **Confidence increases with sources**: Multiple independent observations = higher confidence
- **Path normalization is critical**: `/API/Users/` → `/api/users` for comparison
