"""Tests for Stage 2 keyword extraction."""

from surfacelens.discovery.keywords import extract_keywords, normalize_tokens
from surfacelens.models import Finding, Source


def test_normalize_tokens_splits_case_and_delimiters():
    tokens = normalize_tokens("featureFlags/user-profiles v2 9f3a1c2d")
    assert "feature" in tokens
    assert "features" in tokens
    assert "flag" in tokens
    assert "flags" in tokens
    assert "user" in tokens
    assert "profile" in tokens
    assert "profiles" in tokens
    assert "v" not in tokens
    assert "2" not in tokens
    assert "9f3a1c2d" not in tokens


def test_normalize_tokens_drops_stop_words():
    assert normalize_tokens("/api/the-users.json") == {"user", "users"}


def test_extract_keywords_combines_sources_and_counts():
    findings = [
        Finding(asset="example.test", host="example.test", path="/api/user-profiles", source=Source.JAVASCRIPT),
        Finding(asset="example.test", host="example.test", path="/api/users", source=Source.BROWSER),
    ]
    metadata = {
        "json_keys": ["displayName", "users"],
        "js_paths": ["/api/user-profiles"],
        "sitemap_paths": ["/docs/users"],
        "page_title": "User Operations",
        "link_text": ["User Profiles"],
    }

    records = {record["keyword"]: record for record in extract_keywords(findings, metadata)}

    assert records["user"]["count"] >= 4
    assert "path" in records["user"]["sources"]
    assert "json" in records["display"]["sources"]
    assert "javascript" in records["profile"]["sources"]
    assert "sitemap" in records["doc"]["sources"]
    assert "page_title" in records["operation"]["sources"]
    assert "link_text" in records["profile"]["sources"]


def test_extract_keywords_is_sorted_and_deterministic():
    records = extract_keywords([], {"json_keys": ["zeta", "alpha", "zeta"]})
    assert [record["keyword"] for record in records] == sorted(record["keyword"] for record in records)
    assert [record["keyword"] for record in records] == ["alpha", "alphas", "zeta", "zetas"]


def test_extract_keywords_caps_noisy_link_text_and_skips_bogus_plurals():
    noisy_links = [f"Department Topic{i} Overview" for i in range(150)]
    records = extract_keywords(
        [Finding(asset="example.test", host="example.test", path="/api/billing", source=Source.HTTP, status=200)],
        {"link_text": ["Applied Engineering", "Apply Online", *noisy_links]},
        max_keywords=20,
    )
    kws = {r["keyword"] for r in records}
    assert len(records) <= 20
    assert "billing" in kws
    assert "applieds" not in kws
    assert "applys" not in kws


def test_extract_keywords_fixes_y_plurals_and_drops_numbered_sitemap_tokens():
    records = extract_keywords([], {"json_keys": ["university", "technology", "sitemap1", "sitemap9"]})
    kws = {r["keyword"] for r in records}
    assert "university" in kws
    assert "universities" in kws
    assert "universitys" not in kws
    assert "technologys" not in kws
    assert "sitemap1" not in kws
    assert "sitemap9" not in kws
