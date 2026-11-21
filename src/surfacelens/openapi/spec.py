"""Safe OpenAPI/Swagger document loading and endpoint normalization."""

import json
import re
from pathlib import Path
from typing import Any

import yaml

MAX_SPEC_BYTES = 5 * 1024 * 1024
HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
_PARAMETER_RE = re.compile(r"\{[^/{}]+\}")
_NUMERIC_SEGMENT_RE = re.compile(r"/\d+(?=/|$)")


def load_spec_text(content: str, filename: str | None = None) -> dict[str, Any]:
    """Parse and validate uploaded spec text without resolving references."""
    if not content:
        raise ValueError("OpenAPI specification is empty")
    if len(content.encode("utf-8")) > MAX_SPEC_BYTES:
        raise ValueError("OpenAPI specification exceeds the 5 MB limit")
    if filename:
        suffix = Path(filename).suffix.lower()
        if suffix not in {".yaml", ".yml", ".json"}:
            raise ValueError("OpenAPI specification must be a .yaml, .yml, or .json file")
        try:
            document = json.loads(content) if suffix == ".json" else yaml.safe_load(content)
        except (json.JSONDecodeError, yaml.YAMLError) as exc:
            raise ValueError("OpenAPI specification is not valid YAML or JSON") from exc
    else:
        try:
            document = yaml.safe_load(content)
        except yaml.YAMLError as exc:
            raise ValueError("OpenAPI specification is not valid YAML or JSON") from exc
    return validate_spec_document(document)


def validate_spec_document(document: Any) -> dict[str, Any]:
    """Validate shape and return the original document unchanged."""
    if not isinstance(document, dict):
        raise ValueError("OpenAPI specification must be an object")
    version = document.get("openapi") or document.get("swagger")
    if not isinstance(version, str):
        raise ValueError("Document must declare an OpenAPI or Swagger version")
    if "paths" not in document or not isinstance(document["paths"], dict):
        raise ValueError("Document must contain a paths object")
    return document


def canonical_path(path: str) -> str:
    """Normalize spec parameters and numeric live path segments to one shape."""
    normalized = path.split("?", 1)[0].split("#", 1)[0].lower()
    normalized = _PARAMETER_RE.sub("{param}", normalized)
    normalized = _NUMERIC_SEGMENT_RE.sub("/{param}", normalized)
    normalized = re.sub(r"/{2,}", "/", normalized)
    if len(normalized) > 1:
        normalized = normalized.rstrip("/")
    return normalized or "/"


def documented_endpoints(document: dict[str, Any]) -> set[tuple[str, str]]:
    """Extract method/path pairs without dereferencing any `$ref` values."""
    endpoints: set[tuple[str, str]] = set()
    for path, operations in document.get("paths", {}).items():
        if not isinstance(path, str) or not isinstance(operations, dict):
            continue
        normalized = canonical_path(path)
        for method in operations:
            method_upper = str(method).upper()
            if method_upper in HTTP_METHODS:
                endpoints.add((method_upper, normalized))
    return endpoints
