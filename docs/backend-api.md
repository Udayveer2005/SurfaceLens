# SurfaceLens Backend API

REST API for running scans and querying shadow API findings.

## Quick Start

### Start the API Server

```bash
# Production mode
python -m uvicorn surfacelens.backend.api:app --host 0.0.0.0 --port 8080

# Development mode (with auto-reload)
python -m uvicorn surfacelens.backend.api:app --host 0.0.0.0 --port 8080 --reload
```

The API will be available at `http://localhost:8080`

## API Endpoints

### Health Check

#### `GET /health`
Check if the API is running.

**Response:**
```json
{
  "status": "healthy"
}
```

---

### Create Scan

#### `POST /scans`
Create a new scan job. The scan runs asynchronously in the background.

**Request Body:**
```json
{
  "target_url": "http://localhost:8000",
  "openapi_file": "path/to/openapi.yaml",
  "collectors": ["http_probe", "js_extractor", "crawler"],
  "max_pages": 10
}
```

**Parameters:**
- `target_url` (required): Target URL to scan
- `openapi_file` (optional): Path to OpenAPI spec for comparison
- `collectors` (optional): List of collectors to run. Default: `["http_probe"]`
  - `http_probe` - Systematic endpoint validation
  - `js_extractor` - Static JavaScript analysis
  - `crawler` - Dynamic browser-based discovery
- `max_pages` (optional): Maximum pages for crawler. Default: `10`

**Response:**
```json
{
  "scan_id": "a1b2c3d4-e5f6-7890-1234-567890abcdef",
  "status": "pending",
  "target_url": "http://localhost:8000",
  "created_at": "2026-10-11T10:00:00.000000",
  "completed_at": null,
  "total_findings": 0,
  "error": null
}
```

**Status Codes:**
- `200` - Scan created successfully
- `422` - Invalid request body

---

### Get Scan Status

#### `GET /scans/{scan_id}`
Get the status and metadata of a scan.

**Response:**
```json
{
  "scan_id": "a1b2c3d4-e5f6-7890-1234-567890abcdef",
  "status": "completed",
  "target_url": "http://localhost:8000",
  "created_at": "2026-10-11T10:00:00.000000",
  "completed_at": "2026-10-11T10:00:15.000000",
  "total_findings": 17,
  "error": null
}
```

**Scan Status:**
- `pending` - Scan is queued
- `running` - Scan is in progress
- `completed` - Scan finished successfully
- `failed` - Scan encountered an error

**Status Codes:**
- `200` - Success
- `404` - Scan not found

---

### Get Scan Results

#### `GET /scans/{scan_id}/results`
Get the full results of a completed scan with all findings.

**Query Parameters:**
- `category` (optional): Filter by endpoint category
  - `aligned` - Documented and observed
  - `shadow` - Undocumented (HIGH RISK)
  - `legacy` - Old versioned endpoints (MEDIUM RISK)
  - `drift` - Differs from spec (MEDIUM RISK)
  - `documented_not_observed` - In spec but not found

**Response:**
```json
{
  "scan": {
    "scan_id": "a1b2c3d4-e5f6-7890-1234-567890abcdef",
    "status": "completed",
    "target_url": "http://localhost:8000",
    "created_at": "2026-10-11T10:00:00.000000",
    "completed_at": "2026-10-11T10:00:15.000000",
    "total_findings": 17,
    "error": null
  },
  "findings": [
    {
      "method": "GET",
      "path": "/api/internal/config",
      "host": "localhost:8000",
      "category": "shadow",
      "documented": false,
      "confidence": 0.75,
      "sources": ["http_probe"],
      "source_count": 1,
      "status_codes": [200],
      "primary_status": 200,
      "version": null
    }
  ],
  "summary": {
    "total": 17,
    "by_category": {
      "aligned": 3,
      "shadow": 8,
      "legacy": 3,
      "drift": 0,
      "documented_not_observed": 3
    },
    "high_risk_count": 11
  }
}
```

**Status Codes:**
- `200` - Success
- `400` - Scan not completed yet
- `404` - Scan not found

---

### List Scans

#### `GET /scans`
List recent scans.

**Query Parameters:**
- `limit` (optional): Number of scans to return. Default: `10`

**Response:**
```json
{
  "scans": [
    {
      "scan_id": "a1b2c3d4-e5f6-7890-1234-567890abcdef",
      "status": "completed",
      "target_url": "http://localhost:8000",
      "created_at": "2026-10-11T10:00:00.000000",
      "completed_at": "2026-10-11T10:00:15.000000",
      "total_findings": 17,
      "error": null
    }
  ]
}
```

---

## Usage Examples

### Python (using httpx)

```python
import httpx
import time

client = httpx.Client(base_url="http://localhost:8080")

# Create a scan
response = client.post("/scans", json={
    "target_url": "http://localhost:8000",
    "openapi_file": "openapi.yaml",
    "collectors": ["http_probe", "crawler"],
    "max_pages": 5
})
scan_id = response.json()["scan_id"]
print(f"Scan created: {scan_id}")

# Poll for completion
while True:
    response = client.get(f"/scans/{scan_id}")
    status = response.json()["status"]
    print(f"Status: {status}")
    
    if status == "completed":
        break
    elif status == "failed":
        print("Scan failed:", response.json()["error"])
        break
    
    time.sleep(2)

# Get results
response = client.get(f"/scans/{scan_id}/results")
results = response.json()

print(f"\nFound {results['summary']['total']} endpoints")
print(f"High-risk: {results['summary']['high_risk_count']}")

# Show shadow APIs
for finding in results["findings"]:
    if finding["category"] == "shadow":
        print(f"⚠️  {finding['method']} {finding['path']} (status: {finding['primary_status']})")
```

### cURL

```bash
# Create a scan
SCAN_ID=$(curl -s -X POST http://localhost:8080/scans \
  -H "Content-Type: application/json" \
  -d '{
    "target_url": "http://localhost:8000",
    "collectors": ["http_probe"]
  }' | jq -r '.scan_id')

echo "Scan ID: $SCAN_ID"

# Wait a few seconds
sleep 10

# Get results
curl -s http://localhost:8080/scans/$SCAN_ID/results | jq

# Get only shadow APIs
curl -s "http://localhost:8080/scans/$SCAN_ID/results?category=shadow" | jq
```

---

## Endpoint Categories Explained

| Category | Risk | Description | Example |
|----------|------|-------------|---------|
| **aligned** | ✅ Low | Documented in OpenAPI spec and observed live | `GET /api/users` |
| **shadow** | ⚠️ High | Undocumented endpoint that exists | `GET /api/internal/config` |
| **legacy** | ⚠️ Medium | Old versioned endpoint (v1, v2, etc.) | `GET /api/v1/users` |
| **drift** | ⚠️ Medium | Exists but differs from spec | `DELETE /api/users` (method not in spec) |
| **documented_not_observed** | ℹ️ Info | In spec but not found live (404) | `GET /api/reports` |

---

## Understanding Results

### Confidence Score
- **0.5** - Single source
- **0.75** - Two sources agree
- **1.0** - Three or more sources agree

Higher confidence means multiple independent collectors found the same endpoint.

### High-Risk Count
Sum of `shadow` + `legacy` endpoints. These are undocumented and should be reviewed.

### Status Codes
- **200** - Endpoint works
- **401/403** - Protected (requires auth)
- **404** - Not found (excluded from results)
- **500** - Server error

---

## Production Deployment

### Using Docker

```dockerfile
FROM python:3.11-slim

WORKDIR /app
COPY . .

RUN pip install -r requirements.txt
RUN playwright install chromium

EXPOSE 8080

CMD ["uvicorn", "surfacelens.backend.api:app", "--host", "0.0.0.0", "--port", "8080"]
```

### Environment Variables

None required. All configuration is per-scan via the API.

---

## API Documentation (Swagger/OpenAPI)

FastAPI automatically generates interactive API documentation:

- **Swagger UI**: http://localhost:8080/docs
- **ReDoc**: http://localhost:8080/redoc
- **OpenAPI Schema**: http://localhost:8080/openapi.json

---

## Limitations

### In-Memory Storage
Current implementation stores scans in memory. Restarting the server clears all scan history.

**For production**, replace with persistent storage:
- Database (PostgreSQL, MongoDB)
- Redis (for caching)
- S3 (for scan archives)

### No Authentication
API is open. Add authentication for production:
- API keys
- OAuth2
- JWT tokens

### Single Instance
Background tasks run in-process. For high load, use:
- Celery with Redis/RabbitMQ
- Task queue (AWS SQS, Google Cloud Tasks)

---

## Testing

Run API integration tests:
```bash
# Start API server first
python -m uvicorn surfacelens.backend.api:app --host 127.0.0.1 --port 8080

# In another terminal
pytest tests/integration/test_backend_api.py -v
```

All 12 API tests should pass ✅

---

## Next Steps

1. **Add persistence** - Store scans in a database
2. **Add authentication** - Secure the API
3. **Add webhooks** - Notify when scans complete
4. **Add rate limiting** - Prevent abuse
5. **Add scan scheduling** - Recurring scans
