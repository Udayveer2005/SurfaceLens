"""
OpenAPI specification parser for SurfaceLens.

Parses OpenAPI 3.x YAML files and extracts documented API endpoints.
"""

from pathlib import Path
from typing import Set, Tuple

import yaml

from surfacelens.utils.paths import normalize_path


def parse_openapi(file_path: str | Path) -> Set[Tuple[str, str]]:
    """
    Parse an OpenAPI spec and extract documented (method, path) pairs.

    Args:
        file_path: Path to openapi.yaml file

    Returns:
        Set of (method, normalized_path) tuples representing documented endpoints.
        Example: {("GET", "/api/users"), ("POST", "/api/orders")}

    Note:
        - Paths are normalized (lowercase, no trailing slash)
        - Path parameters like {id} are kept as-is for now
        - Returns empty set if file doesn't exist or is invalid
    """
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            spec = yaml.safe_load(f)
    except (FileNotFoundError, yaml.YAMLError):
        return set()

    if not spec or 'paths' not in spec:
        return set()

    documented = set()

    for path, methods in spec['paths'].items():
        normalized = normalize_path(path)

        for method, operation in methods.items():
            # Only count actual HTTP methods, skip $ref, parameters, etc.
            if method.upper() in ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']:
                documented.add((method.upper(), normalized))

    return documented


def is_documented(method: str, path: str, openapi_file: str | Path) -> bool:
    """
    Check if a specific endpoint is documented in an OpenAPI spec.

    Args:
        method: HTTP method (e.g., "GET", "POST")
        path: API path (will be normalized)
        openapi_file: Path to openapi.yaml

    Returns:
        True if the endpoint is documented, False otherwise
    """
    documented = parse_openapi(openapi_file)
    normalized = normalize_path(path)
    return (method.upper(), normalized) in documented


if __name__ == "__main__":
    import sys
    import json

    file_path = sys.argv[1] if len(sys.argv) > 1 else "test-environment/api-target/openapi.yaml"
    documented = parse_openapi(file_path)

    print(f"Found {len(documented)} documented endpoints:")
    for method, path in sorted(documented):
        print(f"  {method} {path}")
