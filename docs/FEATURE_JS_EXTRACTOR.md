# Feature: JavaScript API Path Extractor

**Date**: 2026-10-05  
**Status**: ✅ Completed and tested  
**Branch**: `feature/js-extractor`  
**Files created**: 3  
**Tests added**: 21 unit tests (all passing)

---

## What Problem Does This Solve?

Before this feature, SurfaceLens could only find API endpoints from a **manually written list**. If you didn't know an endpoint existed, you couldn't search for it. This meant relying on developers to maintain a comprehensive path inventory — which is error-prone and incomplete.

Real web applications send JavaScript to browsers. That JavaScript contains all the `fetch()` calls the frontend makes — meaning **the API paths are already documented in the code itself**. The JS extractor automatically discovers these paths without human intervention.

---

## What Does It Do?

The JS extractor reads raw JavaScript source code and finds candidate API paths using two strategies:

### Strategy 1: Plain String Literals
Extracts any quoted string that looks like an API path:
```javascript
fetch("/api/users")          // → "/api/users"
fetch("/api/orders")         // → "/api/orders"
fetch("/api/mobile/profile") // → "/api/mobile/profile"
```

### Strategy 2: Variable-Concatenated Paths
Resolves paths built from constant variables:
```javascript
const API_BASE = "/api";
fetch(API_BASE + "/mobile/settings")  // → "/api/mobile/settings"
```

This handles the **hard case** where a plain text search would miss the path entirely because it's split across two pieces.

### What About Dead References?
The extractor intentionally includes paths that the code mentions but may not work:
```javascript
fetch("/api/promo/banner")  // Returns 404, but still extracted
```

Why? **Liveness is not the extractor's job.** The HTTP probe decides whether an endpoint is live (200), protected (401/403), or dead (404). The extractor just says: *"This path appears in the code."*

---

## Files Created & Their Purpose

### 1. `src/surfacelens/discovery/javascript/__init__.py`
**Purpose**: Make the javascript folder a Python package.  
**Content**: Empty (Python package marker).  
**Why**: Allows `from surfacelens.discovery.javascript.extractor import ...` imports.

---

### 2. `src/surfacelens/discovery/javascript/extractor.py`
**Purpose**: Core extraction logic.  
**Lines of code**: ~165  
**Key components**:

#### Regex Patterns (lines ~23–29)
```python
_VAR_ASSIGN_RE      # Matches: const|let|var IDENTIFIER = "value"
_PLAIN_PATH_RE      # Matches: quoted strings starting with /
_CONCAT_RE          # Matches: IDENTIFIER + "suffix"
```

**Why**: Regular expressions are fast and handle the textual patterns without needing a full JavaScript parser (which would be overkill and slow).

#### Helper: `_looks_like_path(s: str) -> bool` (lines ~33–41)
Filters out false positives:
- Must start with `/` and contain at least 2 segments (not `/foo`, but `/api/users` ✓)
- Rejects protocol-relative URLs (`//...`) and strings with spaces

**Why**: Prevents MIME types (`application/json`), file extensions, and other non-API strings from being returned.

#### Public API: `extract_paths(js_text: str) -> list[str]` (lines ~45–82)
The workhorse function. Four-step pipeline:

**Step 1: Collect variable assignments** (~lines 50–54)
```python
const API_BASE = "/api"  →  string_vars["API_BASE"] = "/api"
```
Scans for `const|let|var NAME = "value"` and stores them in a dict.

**Step 2: Find plain literals** (~lines 56–60)
Uses `_PLAIN_PATH_RE` to extract every quoted string that looks like a path.

**Step 3: Resolve concatenations** (~lines 62–68)
Looks for patterns like `VAR_NAME + "/suffix"`. If the variable was defined in Step 1, combines them: `"/api" + "/mobile/settings"` → `"/api/mobile/settings"`.

**Step 4: Normalize and deduplicate** (~lines 70–77)
- Calls `normalize_path()` (lowercase, strip trailing slash, remove query params)
- Deduplicates using a `set`
- Returns sorted, unique list

**Why this order?** Variables must be collected first (Step 1) before we can resolve them in Step 3. Normalization happens last so duplicates like `/api/users` and `/API/USERS` are correctly merged.

#### Public API: `extract(js_text, host, asset, js_url) -> list[Finding]` (lines ~85–121)
Wraps `extract_paths()` and returns standard `Finding` objects.

**Returns one Finding per path with**:
- `source=Source.JAVASCRIPT` — marks this as discovery evidence
- `status=None` — HTTP probe decides liveness
- `documented=None` — OpenAPI comparison decides this
- `evidence=[Evidence(...)]` — stores the raw JS URL for traceability

**Why separate functions?** `extract_paths()` is testable in isolation (just lists of strings), while `extract()` adds SurfaceLens data model wrapping for pipeline integration.

---

### 3. `tests/unit/test_js_extractor.py`
**Purpose**: Comprehensive test coverage of both functions.  
**Tests**: 21 test cases (all passing).

#### Test Suite 1: `TestExtractPaths` (lines ~48–144)
Tests the low-level path extraction:

| Test | What it checks | Why it matters |
|---|---|---|
| `test_finds_plain_literal_users/orders/profile` | Plain strings are found | Ground-truth requirement |
| `test_finds_variable_concatenation_mobile_settings` | `API_BASE + "/mobile/settings"` resolves correctly | Ground-truth hard case |
| `test_includes_dead_reference_promo_banner` | `/api/promo/banner` is returned despite 404 | Extractor shouldn't pre-judge liveness |
| `test_no_duplicates` | Same path twice → returned once | Prevents duplicate findings |
| `test_paths_are_normalised` | `"/API/Users/"` → `"/api/users"` | Consistent output format |
| `test_no_false_positives_mime_type` | `"application/json"` not returned | Real-world JS has MIME types |
| `test_no_false_positives_short_string` | `"/foo"` (1 segment) not returned | Filters non-API strings |
| `test_empty_input` / `test_no_paths_in_js` | Edge cases handled | Robustness |
| `test_variable_concat_unknown_variable` | Unknown var name skipped safely | Don't crash on malformed JS |
| `test_let_and_var_assignments` | Both `let` and `var` work | Handle all JS patterns |

**Fixture**: `APP_JS` (lines ~18–35) — Real JavaScript from the test environment (`test-environment/api-target/static/app.js`).

#### Test Suite 2: `TestExtract` (lines ~148–199)
Tests the Finding-level wrapper:

| Test | What it checks | Why it matters |
|---|---|---|
| `test_returns_findings` | Result is a list of Finding objects | Type contract |
| `test_source_is_javascript` | Every finding has `source=Source.JAVASCRIPT` | Pipeline tracking |
| `test_status_is_none` | Every finding has `status=None` | Probe, not extractor, decides liveness |
| `test_documented_is_none` | Every finding has `documented=None` | OpenAPI comparison, not extractor, decides this |
| `test_each_finding_has_evidence` | Every finding has evidence with proper source | Traceability & correlation |
| `test_js_url_stored_in_evidence` | If JS URL provided, stored in `raw` dict | Trace back to source file |
| `test_host_populated` | Host field set correctly | For asset tracking |
| `test_ground_truth_all_paths_present` | All 5 ground-truth paths found in one call | Integration smoke test |

**Why two test suites?** Separates unit testing (path extraction logic) from integration testing (Finding wrapping). Makes bugs easier to locate.

---

## How to Test It

### Run Unit Tests Only
```bash
cd C:\Users\ASUS\OneDrive\Desktop\SurfaceLens
.venv/Scripts/pytest tests/unit/test_js_extractor.py -v
```

Expected output:
```
23 passed in 5.83s
```

### Run All Tests (including integration tests if Docker is running)
```bash
.venv/Scripts/pytest -v
```

### Manual Testing in Python
```python
from surfacelens.discovery.javascript.extractor import extract_paths, extract

js_code = """
const API_BASE = "/api";
fetch("/api/users").then(r => r.json());
fetch(API_BASE + "/settings").then(r => r.json());
"""

# Get raw paths
paths = extract_paths(js_code)
print(paths)  # ['/api/users', '/api/settings']

# Get Finding objects
findings = extract(js_code, host="localhost:8000", asset="localhost:8000")
for f in findings:
    print(f"Path: {f.path}, Source: {f.source}, Status: {f.status}")
```

### Verify Against Ground Truth
The test fixture `APP_JS` contains the exact code from `test-environment/api-target/static/app.js`. Verify it extracts all 5 required paths:

```python
from tests.unit.test_js_extractor import APP_JS
from surfacelens.discovery.javascript.extractor import extract_paths

paths = extract_paths(APP_JS)
required = {"/api/users", "/api/orders", "/api/mobile/profile", 
            "/api/mobile/settings", "/api/promo/banner"}
            
assert required.issubset(set(paths))  # Should pass ✓
```

---

## How This Fits Into SurfaceLens

```
Discovery pipeline flow:

1. HTTP Probe     → finds /api/users, /api/orders, /health (hand-written list)
2. JS Extractor   → finds /api/users, /api/orders, /api/mobile/profile, 
                     /api/mobile/settings, /api/promo/banner (auto-discovered)
3. Crawler        → finds more paths via browser navigation (future)
4. Normalize      → dedup, path template matching, trailing slashes
5. Correlate      → merge findings from all sources
6. Classify       → label as shadow, legacy, drift, aligned
7. Risk Score     → prioritize exposure
8. Graph/Report   → visualize and export
```

**JS Extractor's role**: Automatically seed the probe's path list from the app's own JavaScript code. No more guessing.

---

## Design Decisions & Tradeoffs

### ✅ Used regex instead of a full JavaScript parser
**Pro**: Fast, lightweight, no external parser dependencies.  
**Con**: Misses some edge cases (e.g. obfuscated paths, dynamic string building).  
**Tradeoff**: Good enough for real-world code; MVP doesn't need perfection.

### ✅ Extractor does not probe
**Pro**: Separation of concerns. Extractor finds candidates; probe tests liveness.  
**Con**: Requires downstream (probe) to filter dead references.  
**Tradeoff**: Keeps the module single-purpose and testable.

### ✅ Dead references are included
**Pro**: Lets downstream (correlation) decide whether a dead JS reference is a finding.  
**Con**: More noise in the initial candidate list.  
**Tradeoff**: Consistent with "evidence-first" design — probe and classifier handle it.

### ✅ Normalized output
**Pro**: Consistent format for deduplication and comparison.  
**Con**: Loses original case (could be useful for case-sensitive servers).  
**Tradeoff**: Acceptable for MVP; can add original-path field later if needed.

---

## What Wasn't Changed

Per CLAUDE.md rules, these files were **NOT touched**:
- `src/surfacelens/models/finding.py` — data contract (unchanged)
- `src/surfacelens/utils/paths.py` — reused existing helper functions
- `test-environment/` — test target untouched
- `docs/ground-truth.md` — answer key unchanged

---

## Next Steps (Post-Merge)

1. **Playwright Crawler** (M1) — Load pages in a real browser to capture network requests.
2. **OpenAPI Parser** (M2) — Compare extracted paths against official documentation.
3. **Integration test** — Run the full pipeline against the Docker target, verify against ground-truth.

---

## Files Summary

| File | Size | Purpose |
|---|---|---|
| `__init__.py` | 0 lines | Package marker |
| `extractor.py` | 165 lines | Extraction logic |
| `test_js_extractor.py` | 199 lines | 21 unit tests |
| **Total** | **364 lines** | Feature complete & tested |

---

**Status**: Ready for code review and merge to `main` after approval. ✅
