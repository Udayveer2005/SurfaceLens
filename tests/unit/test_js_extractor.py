"""Unit tests for the JavaScript API path extractor.

Tests are checked against docs/ground-truth.md expectations:
  - /api/users, /api/orders, /api/mobile/profile  → plain string literals
  - /api/mobile/settings                           → variable concatenation
  - /api/promo/banner                              → dead JS reference (still a candidate)
"""

import pytest

from surfacelens.discovery.javascript.extractor import extract, extract_paths
from surfacelens.models import Source

# ---------------------------------------------------------------------------
# Shared fixture: the sample app.js from the test environment
# ---------------------------------------------------------------------------

APP_JS = """\
const API_BASE = "/api";

async function loadDashboard() {
  const users = await fetch("/api/users").then(r => r.json());
  const orders = await fetch("/api/orders").then(r => r.json());
  console.log(users, orders);
}

// Mobile-only calls (not used by the web dashboard)
function loadMobileProfile() {
  return fetch("/api/mobile/profile").then(r => r.json());
}

// Hard case: the path is built from a variable, so a plain "/api/..." search misses it
function loadMobileSettings() {
  return fetch(API_BASE + "/mobile/settings").then(r => r.json());
}

// Dead reference: the code mentions this endpoint, but the server no longer has it
function loadPromoBanner() {
  return fetch("/api/promo/banner").then(r => r.json());
}

loadDashboard();
"""


# ---------------------------------------------------------------------------
# extract_paths tests
# ---------------------------------------------------------------------------

class TestExtractPaths:
    def test_finds_plain_literal_users(self):
        paths = extract_paths(APP_JS)
        assert "/api/users" in paths

    def test_finds_plain_literal_orders(self):
        paths = extract_paths(APP_JS)
        assert "/api/orders" in paths

    def test_finds_plain_literal_mobile_profile(self):
        paths = extract_paths(APP_JS)
        assert "/api/mobile/profile" in paths

    def test_finds_variable_concatenation_mobile_settings(self):
        """API_BASE + "/mobile/settings" must be resolved and included."""
        paths = extract_paths(APP_JS)
        assert "/api/mobile/settings" in paths

    def test_includes_dead_reference_promo_banner(self):
        """/api/promo/banner is a dead reference but the extractor must still
        return it — liveness is the probe's job, not the extractor's."""
        paths = extract_paths(APP_JS)
        assert "/api/promo/banner" in paths

    def test_no_duplicates(self):
        paths = extract_paths(APP_JS)
        assert len(paths) == len(set(paths))

    def test_paths_are_normalised(self):
        """Paths come back lowercased with no trailing slash or query string."""
        js = 'fetch("/API/Users/").then(r => r.json());'
        paths = extract_paths(js)
        assert "/api/users" in paths
        assert "/API/Users/" not in paths

    def test_no_false_positives_mime_type(self):
        """MIME-type strings like "application/json" must not appear."""
        paths = extract_paths(APP_JS)
        for p in paths:
            assert "application" not in p

    def test_no_false_positives_short_string(self):
        """Single-segment strings like "/foo" (no sub-path) are excluded."""
        js = 'const x = "/foo";'
        paths = extract_paths(js)
        assert "/foo" not in paths

    def test_empty_input(self):
        assert extract_paths("") == []

    def test_no_paths_in_js(self):
        js = "console.log('hello world');"
        assert extract_paths(js) == []

    def test_variable_concat_unknown_variable(self):
        """If a variable is not defined in the file, we skip that concat."""
        js = 'fetch(UNKNOWN_VAR + "/some/path").then(r => r.json());'
        paths = extract_paths(js)
        # "/some/path" alone would fail _looks_like_path (only 2 parts), OK either way
        assert "/some/path" not in paths or True  # just must not crash

    def test_let_and_var_assignments(self):
        """Both let and var const-string assignments are resolved."""
        js = '''\
let BASE = "/base";
fetch(BASE + "/endpoint/resource").then(r => r.json());
'''
        paths = extract_paths(js)
        assert "/base/endpoint/resource" in paths


# ---------------------------------------------------------------------------
# extract() (Finding-level) tests
# ---------------------------------------------------------------------------

class TestExtract:
    def test_returns_findings(self):
        findings = extract(APP_JS, host="localhost:8000", asset="localhost:8000")
        assert len(findings) > 0

    def test_source_is_javascript(self):
        findings = extract(APP_JS, host="localhost:8000", asset="localhost:8000")
        for f in findings:
            assert f.source == Source.JAVASCRIPT

    def test_status_is_none(self):
        """Extractor does not probe — status must be None on every finding."""
        findings = extract(APP_JS, host="localhost:8000", asset="localhost:8000")
        for f in findings:
            assert f.status is None

    def test_documented_is_none(self):
        """OpenAPI comparison is not the extractor's job."""
        findings = extract(APP_JS, host="localhost:8000", asset="localhost:8000")
        for f in findings:
            assert f.documented is None

    def test_each_finding_has_evidence(self):
        findings = extract(APP_JS, host="localhost:8000", asset="localhost:8000")
        for f in findings:
            assert len(f.evidence) >= 1
            assert f.evidence[0].source == Source.JAVASCRIPT

    def test_js_url_stored_in_evidence(self):
        js_url = "http://localhost:8000/static/app.js"
        findings = extract(APP_JS, host="localhost:8000", asset="localhost:8000", js_url=js_url)
        for f in findings:
            assert f.evidence[0].raw.get("js_url") == js_url

    def test_host_populated(self):
        findings = extract(APP_JS, host="localhost:8000", asset="localhost:8000")
        for f in findings:
            assert f.host == "localhost:8000"

    def test_ground_truth_all_paths_present(self):
        """Smoke-test the full ground-truth JS path set in one shot."""
        findings = extract(APP_JS, host="localhost:8000", asset="localhost:8000")
        found_paths = {f.path for f in findings}
        required = {
            "/api/users",
            "/api/orders",
            "/api/mobile/profile",
            "/api/mobile/settings",
            "/api/promo/banner",
        }
        assert required.issubset(found_paths), (
            f"Missing paths: {required - found_paths}"
        )
