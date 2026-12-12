# SurfaceLens End-to-End Demo Script

Use this 3-minute walkthrough to demonstrate SurfaceLens end to end—from OpenAPI upload and human-in-the-loop discovery to risk prioritization and executive HTML reporting.

---

## Pre-Demo Checklist (30 seconds before presenting)

Start the authorized Docker test target (`localhost:8000`) and the SurfaceLens backend (`localhost:8080`):

```powershell
# Terminal 1: Start Docker test target (port 8000)
docker compose -f test-environment/docker-compose.yml up -d

# Terminal 2: Start SurfaceLens backend + dashboard (port 8080)
.venv\Scripts\python.exe -m uvicorn surfacelens.backend.api:app --host 0.0.0.0 --port 8080
```

Verify both services are healthy:
- Target: `http://localhost:8000/health` -> `{"status":"ok"}`
- SurfaceLens Dashboard: `http://localhost:8080/dashboard`

---

## Live Demo Flow

### 1. Problem Framing (20 seconds)
> "Organizations deploy OpenAPI specs, but code evolves faster than documentation—leaving shadow internal routes, forgotten legacy versions, and JS-hidden endpoints exposed. SurfaceLens discovers live API surface, correlates it against OpenAPI, explains *why* an endpoint is risky, and produces a printable security report."

### 2. Launch Authorized Phase 1 Recon (30 seconds)
1. Open **`http://localhost:8080/dashboard`** and click **Run New Scan**.
2. Enter Target URL: `http://localhost:8000`
3. Enter Authorization Allowlist: `http://localhost:8000`
4. Upload **`test-environment/api-target/openapi.yaml`** as the official API inventory.
5. Check **"I confirm I am authorized to scan this target"** and click **Start Scan**.

### 3. Human-in-the-Loop Keyword Review & Phase 2 Deep Scan (30 seconds)
1. Show that SurfaceLens pauses after passive recon (homepage, robots/sitemap, JS bundle extraction, browser crawl) to present extracted keywords.
2. Select bundled list **`small`**, review the candidate count & time estimate, and click **Start Deep Scan**.
3. Highlight the live progress bar and polite rate-limited enumeration with catch-all detection.

### 4. Walk Through Findings & Risk Explainability (60 seconds)
Once the scan completes, highlight the key discoveries:
- **Critical Shadow APIs (`80/100`)**: Filter or click `/api/internal/config` and `/api/internal/metrics`. Open the Inspector Modal to show the plain-language risk reasons (*Undocumented live endpoint*, *High-sensitivity path keyword*, *Reachable without authentication*).
- **Auth Damping (`50/100`)**: Inspect `/api/admin/debug` (`401`). Point out that SurfaceLens keeps `401/403` endpoints instead of discarding them, while reducing risk score because authentication is enforced.
- **Legacy Versions (`60/100`)**: Show `/api/v1/users`, `/api/v1/orders`, and `/api/v2/users` flagged as `LEGACY`.
- **JS-Only Discovery & Dead Reference Pruning**: Show `/api/mobile/profile` and `/api/mobile/settings` (`API_BASE + "/mobile/settings"`), and note that `/api/promo/banner` (`404` in `app.js`) was pruned instead of generating a false live alert.
- **Benign Endpoint Damping (`0/100`)**: Show `/health` and `/openapi.yaml` ranked `INFO (0)`.

### 5. Export Executive HTML Report & Persistence Proof (30 seconds)
1. Click the **Report** button in the top-right export bar (`Wordlist`, `JSON`, `CSV`, `Report`).
2. A self-contained, print-ready HTML executive security report opens in a new tab with risk bars, inventory table, and per-endpoint evidence.
3. Optional: Refresh the browser or restart the backend to show **Scan History** loading directly from SQLite (`surfacelens.db`).

---

## Automated CLI Evaluation Demo (Optional)

To show automated regression validation against the ground truth answer key:

```powershell
.venv\Scripts\python.exe scripts\evaluate_ground_truth.py
.venv\Scripts\python.exe -m pytest tests\integration\test_ground_truth_regression.py -v
```
