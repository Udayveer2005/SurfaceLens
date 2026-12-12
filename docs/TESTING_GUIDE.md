# Testing SurfaceLens — Complete End-to-End Guide

## Prerequisites Check

1. **Docker test target running:**
   ```bash
   cd test-environment/api-target
   docker-compose up -d
   
   # Verify it's up:
   curl http://localhost:8000/health
   # Should return: {"status":"healthy"}
   ```

2. **Python environment activated:**
   ```bash
   # Make sure you're in the project root
   cd C:/Users/ASUS/OneDrive/Desktop/SurfaceLens
   
   # Activate virtual environment (if not already)
   .venv\Scripts\activate  # Windows
   # OR
   source .venv/bin/activate  # Linux/Mac
   ```

---

## Option 1: Quick Test (Automated Tests)

Run the full test suite to verify everything works:

```bash
# Run all unit and integration tests (175 total)
pytest tests/unit tests/integration -v

# Or run specific test groups:
pytest tests/integration/test_ground_truth_regression.py -v  # End-to-end ground truth regression
pytest tests/integration/test_backend_api.py -v             # Backend API tests
pytest tests/integration/test_dashboard.py -v               # Dashboard tests
pytest tests/integration/test_correlation.py -v             # Correlation tests

# Run standalone ground-truth accuracy report:
python scripts/evaluate_ground_truth.py
```

**Expected result:** All 175 tests should pass ✅

---

## Option 2: Manual End-to-End Test (See It Working)

### Step 1: Start the API Server

```bash
# Start the FastAPI server
python -m uvicorn surfacelens.backend.api:app --host 0.0.0.0 --port 8080

# You should see:
# INFO:     Started server process
# INFO:     Uvicorn running on http://0.0.0.0:8080
```

**Leave this terminal running** and open a new terminal for the next steps.

---

### Step 2: Test the REST API Endpoints

Open a **new terminal** and try these:

```bash
# 1. Check API health
curl http://localhost:8080/health
# Expected: {"status":"healthy"}

# 2. Create a new scan (authorized + allowlist required)
curl -X POST http://localhost:8080/scans \
  -H "Content-Type: application/json" \
  -d '{
    "target_url": "http://localhost:8000",
    "openapi_file": "test-environment/api-target/openapi.yaml",
    "collectors": ["recon"],
    "authorized": true,
    "authorization_allowlist": ["http://localhost:8000"]
  }'

# Expected: Returns JSON with scan_id like:
# {"scan_id":"abc-123-def","status":"pending",...}

# 3. Check scan status (replace SCAN_ID with the one you got)
curl http://localhost:8080/scans/SCAN_ID

# Expected: {"status":"running"} or {"status":"completed"}

# 4. Get scan results (wait ~10 seconds for completion)
curl http://localhost:8080/scans/SCAN_ID/results | jq

# Expected: JSON with findings array showing Shadow APIs, Legacy endpoints, etc.

# 5. Filter for just Shadow APIs
curl "http://localhost:8080/scans/SCAN_ID/results?category=shadow" | jq
```

---

### Step 3: Test the Web Dashboard (THE FUN PART!)

1. **Open your web browser** and go to:
   ```
   http://localhost:8080/dashboard
   ```

2. **You should see:**
   - Dark, modern cybersecurity UI with glassmorphic cards
   - KPI stat tiles showing endpoint counts
   - Donut chart with classification breakdown
   - Bar chart showing collector sources
   - Table of discovered endpoints

3. **Try the scan launcher:**
   - Click the **"Run New Scan"** button (top right, indigo button)
   - Modal pops up with configuration options
   - Make sure target is `http://localhost:8000`
   - OpenAPI path is `test-environment/api-target/openapi.yaml`
   - All 3 collectors checked (Probe, JS Extractor, Crawler)
   - Click **"Start Scan"**

4. **Watch the live progress:**
   - Blue progress banner appears at top
   - Timer shows elapsed seconds
   - Wait ~15-20 seconds for completion (Playwright crawler takes time)

5. **Explore the results:**
   - **KPI Cards** update with new counts
   - **Charts** animate with new data
   - **Table** populates with findings
   - Click any row to **Inspect** evidence

6. **Try filtering:**
   - Click the **"Shadow"** pill filter
   - See only high-risk undocumented endpoints
   - Try the search box: type `/api/internal`

7. **Inspect a Shadow API:**
   - Click on `/api/internal/config` row
   - Evidence drawer opens on right
   - Read the verdict: "⚠️ SHADOW API DETECTED"
   - See which collectors found it
   - Copy the cURL command and test it yourself

---

## Option 3: Quick Visual Demo (Screenshot Test)

If you just want to see if the UI looks right:

1. Start the server: `python -m uvicorn surfacelens.backend.api:app --port 8080`
2. Open browser: `http://localhost:8080/dashboard`
3. **Look for these visual elements:**
   - ✅ Dark navy background (`#0B0F19`)
   - ✅ SurfaceLens logo with gradient (top left)
   - ✅ 5 KPI stat cards across the top
   - ✅ Donut chart with center number
   - ✅ Bar chart with 3 colored series
   - ✅ Searchable table with pill filters
   - ✅ "Run New Scan" button (indigo, top right)

---

## Option 4: API Documentation (Interactive Swagger)

Open in browser:
```
http://localhost:8080/docs
```

This is the **interactive Swagger UI** where you can:
- See all API endpoints
- Try them out directly from the browser
- No need for cURL or Postman

**Try it:**
1. Click **POST /scans**
2. Click **"Try it out"**
3. Edit the JSON body
4. Click **"Execute"**
5. See the response

---

## Expected Results (What "Working" Looks Like)

### API Output Example:
```json
{
  "scan": {
    "scan_id": "abc123",
    "status": "completed",
    "total_findings": 17
  },
  "findings": [
    {
      "method": "GET",
      "path": "/api/internal/config",
      "category": "shadow",
      "documented": false,
      "confidence": 0.75,
      "sources": ["http_probe"],
      "primary_status": 200
    }
  ],
  "summary": {
    "total": 17,
    "by_category": {
      "shadow": 8,
      "legacy": 3,
      "aligned": 3,
      "documented_not_observed": 3
    },
    "high_risk_count": 11
  }
}
```

### Dashboard Visual Indicators:
- **Red pulsing dot** on Shadow APIs card
- **Donut chart** shows ~47% Shadow (red slice)
- **Bar chart** shows HTTP Probe found most endpoints
- **Table rows** with red "🔴 Shadow" badges
- **Evidence drawer** explains why it's a shadow API

---

## Troubleshooting

### If the API won't start:
```bash
# Check if port 8080 is already in use
netstat -ano | findstr :8080

# Or use a different port:
python -m uvicorn surfacelens.backend.api:app --port 8081
```

### If the test target isn't responding:
```bash
# Check Docker is running
docker ps

# Restart the test target
cd test-environment/api-target
docker-compose down
docker-compose up -d
```

### If dashboard shows "Loading..." forever:
1. Check browser console (F12) for errors
2. Verify API is running on port 8080
3. Try refreshing the page (Ctrl+F5)

### If no findings appear:
1. Make sure you ran a scan first (click "Run New Scan")
2. Wait 15-20 seconds for scan to complete
3. Check the scan status at `/scans/{scan_id}`

---

## Quick Smoke Test (1 Minute)

```bash
# 1. Start everything
cd test-environment/api-target && docker-compose up -d && cd ../..
python -m uvicorn surfacelens.backend.api:app --port 8080 &

# 2. Wait 3 seconds, then test
sleep 3
curl http://localhost:8080/health

# 3. Open browser
start http://localhost:8080/dashboard  # Windows
# OR
open http://localhost:8080/dashboard   # Mac
# OR
xdg-open http://localhost:8080/dashboard  # Linux

# Expected: Dashboard opens, click "Run New Scan", wait, see results!
```

---

## What You Should See in a Working System

1. ✅ **API returns 200 OK** on `/health`
2. ✅ **Scan completes** within 20 seconds
3. ✅ **Dashboard loads** with modern dark UI
4. ✅ **KPIs show numbers**: Total ~17, Shadow ~8, Legacy ~3
5. ✅ **Charts render** with colored data
6. ✅ **Table populates** with ~17 rows
7. ✅ **Shadow APIs highlighted** in red
8. ✅ **Evidence drawer opens** when you click a row
9. ✅ **All 83 tests pass** when you run pytest

If you see all of the above, **it's working perfectly!** 🎉
