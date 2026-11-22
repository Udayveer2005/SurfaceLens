"""
Correlation engine implementation.

Merges findings from multiple sources and classifies endpoints.
"""

from collections import Counter, defaultdict
from pathlib import Path
from typing import List, Set, Tuple

from surfacelens.correlation.models import CorrelatedFinding, EndpointCategory
from surfacelens.models import Finding, Source
from surfacelens.risk import score_endpoint
from surfacelens.openapi import parse_openapi
from surfacelens.openapi.spec import canonical_path
from surfacelens.utils.paths import normalize_path


_STATIC_ASSET_EXTENSIONS = (
    ".webp", ".avif", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".css", ".js", ".map", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".webm", ".mp3", ".pdf", ".zip", ".tar", ".gz"
)


def correlate(
    findings: List[Finding],
    openapi_file: str | Path | None = None,
    openapi_document: dict | None = None,
) -> List[CorrelatedFinding]:
    """
    Correlate findings from multiple sources and classify endpoints.

    Args:
        findings: List of Finding objects from all discovery collectors
        openapi_file: Optional path to OpenAPI spec for documentation comparison

    Returns:
        List of CorrelatedFinding objects with classification
    """
    # Parse OpenAPI spec if provided
    documented_endpoints: Set[Tuple[str, str]] = set()
    if openapi_document is not None:
        from surfacelens.openapi.spec import documented_endpoints as extract_documented_endpoints
        documented_endpoints = extract_documented_endpoints(openapi_document)
    elif openapi_file:
        documented_endpoints = {(method, canonical_path(path)) for method, path in parse_openapi(openapi_file)}

    # Group findings by (method, normalized_path)
    grouped = defaultdict(list)
    for finding in findings:
        if finding.path is None:
            continue
        cpath = canonical_path(finding.path)
        if any(cpath.lower().endswith(ext) for ext in _STATIC_ASSET_EXTENSIONS):
            continue
        key = (finding.method.upper(), cpath)
        grouped[key].append(finding)

    # Correlate each group
    correlated = []
    has_openapi = openapi_file is not None or openapi_document is not None
    for (method, path), group_findings in grouped.items():
        correlated_finding = _correlate_group(
            method, path, group_findings, documented_endpoints, has_openapi
        )
        correlated.append(correlated_finding)

    # Check for documented-but-not-observed endpoints
    observed_keys = {(method, canonical_path(path)) for method, path in grouped.keys()}
    for method, path in documented_endpoints:
        if (method, path) not in observed_keys:
            # Create a placeholder CorrelatedFinding
            correlated.append(CorrelatedFinding(
                method=method,
                path=path,
                host="unknown",
                asset="unknown",
                category=EndpointCategory.DOCUMENTED_NOT_OBSERVED,
                documented=True,
                confidence=0.5,
                sources=[],
                source_count=0,
                status_codes=[],
                primary_status=None,
                findings=[],
            ))

    # Calculate explainable exposure risk scores
    for item in correlated:
        item.risk = score_endpoint(item)

    return correlated


def _correlate_group(
    method: str,
    path: str,
    findings: List[Finding],
    documented: Set[Tuple[str, str]],
    has_openapi: bool,
) -> CorrelatedFinding:
    """
    Correlate a group of findings for the same endpoint.

    Args:
        method: HTTP method
        path: Normalized path
        findings: All findings for this endpoint
        documented: Set of documented (method, path) tuples from OpenAPI
        has_openapi: Whether an OpenAPI spec was provided

    Returns:
        Single CorrelatedFinding with merged data and classification
    """
    # Merge data from all findings
    sources = list({f.source.value for f in findings})
    source_count = len(sources)
    status_codes = [f.status for f in findings if f.status is not None]
    primary_status = Counter(status_codes).most_common(1)[0][0] if status_codes else None

    # Determine if documented
    is_documented = (method, path) in documented if has_openapi else None

    # Check if path itself is documented for any method
    path_documented = any(p == path for _, p in documented) if has_openapi else False

    # Extract common metadata
    host = findings[0].host
    asset = findings[0].asset
    version = findings[0].version

    # Classify the endpoint
    category = _classify_endpoint(
        method, path, is_documented, version, primary_status, has_openapi, path_documented=path_documented
    )

    # Calculate granular confidence based on validation level
    confidence = _calculate_confidence(source_count, sources, primary_status, is_documented)

    return CorrelatedFinding(
        method=method,
        path=path,
        host=host,
        asset=asset,
        category=category,
        documented=is_documented,
        confidence=confidence,
        sources=sources,
        source_count=source_count,
        status_codes=status_codes,
        primary_status=primary_status,
        findings=findings,
        version=version,
    )


def _calculate_confidence(
    source_count: int,
    sources: list[str],
    primary_status: int | None,
    documented: bool | None,
) -> float:
    """Calculate granular discovery confidence based on validation level."""
    if source_count >= 3:
        return 1.0
    if source_count == 2:
        return 0.90 if primary_status is not None else 0.80
    if source_count == 1:
        if primary_status is not None:
            return 0.75
        return 0.50
    if documented:
        return 0.50
    return 0.40


def _classify_endpoint(
    method: str,
    path: str,
    is_documented: bool | None,
    version: str | None,
    status: int | None,
    has_openapi: bool,
    path_documented: bool = False,
) -> EndpointCategory:
    """
    Classify an endpoint based on its characteristics.

    Classification logic:
    1. No OpenAPI spec provided (is_documented=None) = UNKNOWN
    2. Documented + observed = ALIGNED
    3. Path in spec but method undocumented = DRIFT
    4. Undocumented + versioned (v1, v2) = LEGACY
    5. Undocumented + internal/admin path = SHADOW
    6. Undocumented + API path = SHADOW
    7. Undocumented + other = UNKNOWN (could be static content, health check, etc.)
    """
    # If no OpenAPI spec was provided, we can't determine if it's documented
    if not has_openapi or is_documented is None:
        return EndpointCategory.UNKNOWN

    if is_documented:
        # Endpoint is in the OpenAPI spec
        return EndpointCategory.ALIGNED

    # Path is in spec, but this method is undocumented
    if path_documented:
        return EndpointCategory.DRIFT

    # Undocumented endpoint - determine type
    if version:
        # Has version in path (v1, v2, etc.) - likely legacy
        return EndpointCategory.LEGACY

    if any(keyword in path for keyword in ['/internal/', '/admin/', '/debug']):
        # Internal/admin paths are typically shadow APIs
        return EndpointCategory.SHADOW

    if path.startswith('/api/'):
        # Undocumented API endpoint
        return EndpointCategory.SHADOW

    # Other undocumented endpoint (health checks, static content, etc.)
    # Without a spec, we can't determine if it should be documented
    return EndpointCategory.UNKNOWN


if __name__ == "__main__":
    import sys
    import json
    from surfacelens.discovery.http.probe import probe

    target = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"
    openapi = sys.argv[2] if len(sys.argv) > 2 else "test-environment/api-target/openapi.yaml"

    # Run discovery
    findings = probe(target)

    # Correlate
    correlated = correlate(findings, openapi)

    # Print results
    print(f"\nCorrelated {len(correlated)} endpoints:\n")
    for cf in sorted(correlated, key=lambda x: (x.category.value, x.path)):
        print(f"{cf.category.value.upper():25} {cf.method:6} {cf.path:30} (sources: {cf.source_count}, status: {cf.primary_status})")
