# Playwright Web Crawler

## Overview
The Playwright crawler dynamically discovers API endpoints by navigating a web application with a real browser. Unlike static analysis, it captures endpoints triggered by JavaScript execution, AJAX calls, and user interactions.

## Key Features
- **Dynamic Discovery**: Runs JavaScript and captures fetch/XHR requests
- **Interaction**: Clicks buttons and scrolls to trigger lazy-loaded content
- **Network Interception**: Captures all HTTP requests the browser makes
- **Real Browser**: Uses Chromium via Playwright for accurate rendering

## What It Finds
The crawler discovers endpoints that are:
- Linked in the HTML
- Called by JavaScript (fetch, XMLHttpRequest)
- Triggered by button clicks and form submissions
- Loaded on scroll (lazy loading)

## What It Doesn't Find
The crawler **cannot** discover:
- Shadow APIs with no frontend references
- Legacy endpoints not used by the UI
- Admin/internal endpoints not linked in the app
- Endpoints requiring authentication flows it can't complete

For comprehensive discovery, combine the crawler with:
- HTTP probe (for systematic path enumeration)
- JavaScript extractor (for static code analysis)
- Traffic capture (for production usage patterns)

## Usage

### Python API
```python
from surfacelens.discovery.crawler import crawl

findings = crawl(
    base_url="http://localhost:8000",
    max_pages=10,        # Maximum pages to visit
    timeout=30000,       # Page load timeout (ms)
    headless=True        # Run browser in headless mode
)

for finding in findings:
    print(f"{finding.method} {finding.path} -> {finding.status}")
```

### Command Line
```bash
python -m surfacelens.discovery.crawler.crawler http://localhost:8000
```

## Output
Returns a list of `Finding` objects with:
- `source`: `Source.BROWSER`
- `method`: HTTP method (GET, POST, etc.)
- `path`: Normalized endpoint path
- `status`: HTTP status code (404s are skipped)
- `evidence`: Details about how it was discovered

## Installation
Requires Playwright and browser binaries:
```bash
pip install playwright
playwright install chromium
```

## Performance
- **Speed**: ~1-2 seconds per page (includes JS execution)
- **Resource**: Moderate (runs a real browser)
- **Coverage**: High for frontend-used endpoints, low for shadow APIs

## Limitations
1. **No authentication**: Can't log in to discover protected areas
2. **Limited interaction**: Only clicks visible buttons (max 5 per page)
3. **Single-page focus**: Doesn't exhaustively explore every interaction path
4. **Frontend-only**: Won't find APIs the frontend doesn't use

## Testing
- Unit tests: `tests/unit/test_crawler.py`
- Integration tests: `tests/integration/test_crawler.py` (requires test target running)

Run tests:
```bash
pytest tests/integration/test_crawler.py -v
```

## Ground Truth Validation
Against the test target (`localhost:8000`), the crawler finds:
- ✅ `/api/users` (called by loadDashboard)
- ✅ `/api/orders` (called by loadDashboard)
- ❌ `/api/v1/*` (not called by frontend)
- ❌ `/api/internal/*` (not called by frontend)
- ❌ `/api/admin/debug` (not called by frontend)

This is expected behavior. Use HTTP probe to discover shadow endpoints.

## Design Decisions
- **Skips 404s**: Per project rules, only endpoints that exist are reported
- **Keeps 401/403**: Protected endpoints are evidence of existence
- **Filters static assets**: Ignores .js, .css, .png, etc.
- **Network idle**: Waits for network to settle before continuing
- **Error tolerance**: Page load failures don't stop the crawl
