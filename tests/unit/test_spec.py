"""Tests for safe OpenAPI/Swagger loading and canonicalization."""

import pytest

from surfacelens.openapi.spec import canonical_path, documented_endpoints, load_spec_text


def test_loads_yaml_openapi_document():
    document = load_spec_text("openapi: 3.0.0\npaths:\n  /users/{id}:\n    get: {}\n", "api.yaml")
    assert documented_endpoints(document) == {("GET", "/users/{param}")}


def test_loads_json_swagger_document():
    document = load_spec_text('{"swagger":"2.0","paths":{"/users":{"post":{}}}}', "api.json")
    assert documented_endpoints(document) == {("POST", "/users")}


def test_rejects_invalid_document():
    with pytest.raises(ValueError, match="OpenAPI or Swagger"):
        load_spec_text("title: not an api", "bad.yaml")


def test_rejects_invalid_extension():
    with pytest.raises(ValueError, match="yaml"):
        load_spec_text("openapi: 3.0.0\npaths: {}", "api.txt")


def test_external_refs_are_not_resolved():
    document = load_spec_text("""openapi: 3.0.0
paths:
  /users:
    get:
      $ref: https://attacker.invalid/operation.yaml
""", "api.yaml")
    assert documented_endpoints(document) == {("GET", "/users")}


def test_numeric_live_path_matches_parameter_path():
    assert canonical_path("/users/5") == "/users/{param}"
    assert canonical_path("/users/{user_id}") == "/users/{param}"
