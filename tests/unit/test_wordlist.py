"""Tests for the API wordlist."""

from surfacelens.discovery.http.wordlist import API_WORDLIST


def test_wordlist_has_sufficient_paths():
    """Wordlist should have 150+ paths for real-world coverage."""
    assert len(API_WORDLIST) >= 150, f"Expected 150+ paths, got {len(API_WORDLIST)}"


def test_wordlist_contains_key_categories():
    """Wordlist should contain paths from all major API categories."""
    # Health / readiness
    assert "/health" in API_WORDLIST
    assert "/healthz" in API_WORDLIST
    assert "/actuator/health" in API_WORDLIST
    assert "/ready" in API_WORDLIST
    assert "/liveness" in API_WORDLIST

    # API versioning
    assert "/api" in API_WORDLIST
    assert "/api/v1" in API_WORDLIST
    assert "/api/v2" in API_WORDLIST
    assert "/v1" in API_WORDLIST
    assert "/v2" in API_WORDLIST

    # Auth / users
    assert "/api/users" in API_WORDLIST
    assert "/api/auth" in API_WORDLIST
    assert "/api/login" in API_WORDLIST
    assert "/api/token" in API_WORDLIST
    assert "/api/me" in API_WORDLIST

    # Admin
    assert "/admin" in API_WORDLIST
    assert "/api/admin" in API_WORDLIST
    assert "/api/admin/users" in API_WORDLIST
    assert "/api/admin/config" in API_WORDLIST

    # Internal / shadow
    assert "/api/internal" in API_WORDLIST
    assert "/api/internal/config" in API_WORDLIST
    assert "/internal" in API_WORDLIST
    assert "/internal/health" in API_WORDLIST

    # GraphQL
    assert "/graphql" in API_WORDLIST
    assert "/api/graphql" in API_WORDLIST
    assert "/graphiql" in API_WORDLIST

    # OpenAPI / Swagger
    assert "/openapi.json" in API_WORDLIST
    assert "/swagger.json" in API_WORDLIST
    assert "/api-docs" in API_WORDLIST
    assert "/api/docs" in API_WORDLIST
    assert "/api/schema" in API_WORDLIST

    # Well-known
    assert "/.well-known/openapi.json" in API_WORDLIST
    assert "/.well-known/security.txt" in API_WORDLIST
    assert "/robots.txt" in API_WORDLIST
    assert "/sitemap.xml" in API_WORDLIST

    # Mobile / versioned
    assert "/api/mobile" in API_WORDLIST
    assert "/api/v1/users" in API_WORDLIST
    assert "/api/v2/users" in API_WORDLIST
    assert "/api/legacy" in API_WORDLIST

    # Webhooks
    assert "/api/webhooks" in API_WORDLIST
    assert "/api/integrations" in API_WORDLIST

    # Payments
    assert "/api/payments" in API_WORDLIST
    assert "/api/billing" in API_WORDLIST
    assert "/api/checkout" in API_WORDLIST

    # Security / audit
    assert "/api/audit" in API_WORDLIST
    assert "/api/logs" in API_WORDLIST
    assert "/api/permissions" in API_WORDLIST
    assert "/api/roles" in API_WORDLIST

    # Metrics / monitoring
    assert "/metrics" in API_WORDLIST
    assert "/api/metrics" in API_WORDLIST
    assert "/api/telemetry" in API_WORDLIST

    # Jobs / async
    assert "/api/jobs" in API_WORDLIST
    assert "/api/tasks" in API_WORDLIST
    assert "/api/queue" in API_WORDLIST
    assert "/api/async" in API_WORDLIST
    assert "/api/batch" in API_WORDLIST

    # Cache / session
    assert "/api/cache" in API_WORDLIST
    assert "/api/session" in API_WORDLIST
    assert "/api/sessions" in API_WORDLIST


def test_wordlist_no_duplicates():
    """Wordlist should not have duplicate paths."""
    assert len(API_WORDLIST) == len(set(API_WORDLIST))


def test_wordlist_paths_are_normalized():
    """All paths should be normalized (lowercase, no trailing slash except root)."""
    for path in API_WORDLIST:
        assert path == path.lower(), f"Path not lowercase: {path}"
        if len(path) > 1:
            assert not path.endswith("/"), f"Path has trailing slash: {path}"


def test_default_paths_alias():
    """DEFAULT_PATHS should be an alias of API_WORDLIST for backward compatibility."""
    from surfacelens.discovery.http.wordlist import DEFAULT_PATHS
    assert DEFAULT_PATHS is API_WORDLIST