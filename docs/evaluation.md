# SurfaceLens Evaluation & Accuracy Report

This document records the end-to-end accuracy evaluation of the SurfaceLens discovery, correlation, classification, and risk scoring pipeline against [docs/ground-truth.md](ground-truth.md) and the Docker test target (`test-environment/api-target/`).

## How to Reproduce

1. Ensure the Docker test target is running on `http://localhost:8000`:
   ```bash
   cd test-environment/api-target
   docker compose up -d
   ```
2. Run the standalone evaluation script or regression test suite:
   ```bash
   python scripts/evaluate_ground_truth.py
   pytest tests/integration/test_ground_truth_regression.py -v
   ```

## Evaluation Summary

Evaluated against the full two-phase pipeline (`recon` -> keyword review merge using `small` bundled baseline -> `deep_scan` -> dead JS reference pruning -> `correlate` + `score_endpoint`):

- **Overall Ground-Truth Match Rate:** **15 / 17 (88.2%)**
- **Read-Only (`GET`) & Exclusion Match Rate:** **15 / 15 (100.0%)**
- **Dead JS Reference Filtering:** `/api/promo/banner` (404) cleanly pruned and **not** reported as live.
- **Protected Endpoint Retention:** `/api/admin/debug` (401) retained as `shadow`, with score damped by auth enforcement (`medium (50)` vs `critical (80)` on unauthenticated `/api/internal/*`).
- **Benign Utility Damping:** `/health` and `/openapi.yaml` scored `info (0)`.

## Accuracy Table: Found vs. Expected

| Method | Endpoint | Expected | Actual | Observed Status | Risk Score | Match |
|---|---|---|---|---|---|---|
| `GET` | `/api/users` | `aligned` | `aligned` | `200` | `low (30)` | PASS |
| `GET` | `/api/users/{param}` | `aligned` | `aligned` | `422` (see note) | `low (20)` | PASS |
| `GET` | `/api/orders` | `aligned` | `aligned` | `200` | `low (30)` | PASS |
| `POST` | `/api/orders` | `aligned` | `documented_not_observed` | `—` | `low (25)` | FAIL |
| `GET` | `/api/products` | `aligned` | `aligned` | `200` | `info (5)` | PASS |
| `GET` | `/api/reports` | `documented_not_observed` | `documented_not_observed` | `—` | `low (10)` | PASS |
| `DELETE` | `/api/users/{param}` | `drift` | `missing` | `—` | `—` | FAIL |
| `GET` | `/api/v1/users` | `legacy` | `legacy` | `200` | `high (60)` | PASS |
| `GET` | `/api/v1/orders` | `legacy` | `legacy` | `200` | `high (60)` | PASS |
| `GET` | `/api/v2/users` | `legacy` | `legacy` | `200` | `high (60)` | PASS |
| `GET` | `/api/internal/config` | `shadow` | `shadow` | `200` | `critical (80)` | PASS |
| `GET` | `/api/internal/metrics` | `shadow` | `shadow` | `200` | `critical (80)` | PASS |
| `GET` | `/api/admin/debug` | `shadow` | `shadow` | `401` | `medium (50)` | PASS |
| `GET` | `/api/mobile/profile` | `shadow` | `shadow` | `200` | `high (65)` | PASS |
| `GET` | `/api/mobile/settings` | `shadow` | `shadow` | `200` | `high (65)` | PASS |
| `GET` | `/api/promo/banner` | `excluded` | `excluded (not live)` | `—` | `—` | PASS |
| `GET` | `/health` | `unknown` | `unknown` | `200` | `info (0)` | PASS |

*(Infrastructure endpoints `GET /` and `GET /openapi.yaml` are also observed as `unknown` with `info (0)` on `/openapi.yaml` and `low (25)` on `/`.)*

## False-Negative Analysis (2 Cases)

1. **`POST /api/orders` classified as `documented_not_observed` (expected `aligned`)**
   - **Cause:** Passive recon (`src/surfacelens/discovery/recon.py`) and Phase 2 enumeration (`src/surfacelens/discovery/deep_scan.py`) intentionally issue only safe read-only `GET` requests (plus `HEAD`/`OPTIONS` if an endpoint responds `405` with an `Allow` header). Neither collector sends `POST` requests during automated enumeration to avoid mutating application state or creating duplicate records.
   - **Mitigation / Future Work:** Dynamic Playwright interactions or opt-in safe method verification (`OPTIONS` or form/JS `fetch(..., {method: 'POST'})` extraction in `extractor.py`) can surface `POST` usage without blind state-mutating requests.

2. **`DELETE /api/users/{id}` not observed (expected `drift`)**
   - **Cause:** Same read-only safety boundary: SurfaceLens does not probe `DELETE`, `PUT`, or `PATCH` methods against endpoints because destructive HTTP calls against an authorized live service could delete user data.
   - **Mitigation / Future Work:** Adding `Allow`-header inspection via `OPTIONS` on discovered endpoints or extracting explicit HTTP method verbs from JS `fetch`/`axios` calls would reveal undocumented methods safely.

## False-Positive & Edge-Case Analysis

### 1. Seven Extra `SHADOW` Findings Returning HTTP `422` under `/api/users/*`

| Method | Endpoint | Category | Status | Risk | Source |
|---|---|---|---|---|---|
| `GET` | `/api/users/admin` | `shadow` | `422` | `high (65)` | `enumeration` |
| `GET` | `/api/users/all` | `shadow` | `422` | `medium (55)` | `enumeration` |
| `GET` | `/api/users/count` | `shadow` | `422` | `medium (55)` | `enumeration` |
| `GET` | `/api/users/debug` | `shadow` | `422` | `high (65)` | `enumeration` |
| `GET` | `/api/users/export` | `shadow` | `422` | `medium (55)` | `enumeration` |
| `GET` | `/api/users/internal` | `shadow` | `422` | `high (65)` | `enumeration` |
| `GET` | `/api/users/me` | `shadow` | `422` | `medium (55)` | `enumeration` |

- **Why this happens:** `build_deep_wordlist()` in `src/surfacelens/backend/review.py` expands seed endpoints like `/api/users` with common suffixes (`/admin`, `/all`, `/count`, `/debug`, `/export`, `/internal`, `/me`). On the FastAPI target, the parameterized route `/api/users/{user_id}` (`user_id: int`) matches any single segment after `/api/users/` and responds with **HTTP 422 Unprocessable Entity** ("Input should be a valid integer") instead of `404`.
- **Why catch-all detection didn't suppress it:** `deep_scan.py` checks a directory baseline using the top-level segment (`/api/.surfacelens-*` -> `404`), not sub-resource paths (`/api/users/.surfacelens-*` -> `422`). Because `422 != 404`, `deep_scan` records these as non-404 responses.
- **How to improve later:** Track sub-path catch-all/validation baselines (e.g., `/api/users/.surfacelens-*`) or treat `422` validation errors on child segments of a documented `{param}` route as parameterized route matches rather than distinct shadow endpoints.

### 2. `GET /api/users/{param}` Primary Status Showing `422` Instead of `200`
- **Why this happens:** When `spec_paths` includes `/api/users/{param}`, `build_deep_wordlist()` adds both the literal template path `/api/users/{param}` (which elicits `422` from FastAPI's `int` path parser) and the concrete sample `/api/users/1` (which elicits `200`). Both normalize to `/api/users/{param}` in `canonical_path()`, resulting in `status_codes = [422, 200]`. Since `422` occurs first in the list, `Counter.most_common(1)` selects `422` as `primary_status`.
- **How to improve later:** Skip sending the literal `{param}` string when a concrete substituted sample (`/api/users/1`) is generated, or rank `200` ahead of `422` in `primary_status` selection.
