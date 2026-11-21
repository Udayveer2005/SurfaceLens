"""JavaScript API path extractor.

Given raw JavaScript text, finds candidate API paths using two strategies:

1. Plain string literals  — any quoted string starting with "/" that looks
   like a path (e.g. "/api/users").
2. Variable concatenation — resolves patterns like ``API_BASE + "/suffix"``
   where the variable was assigned a string constant earlier in the file.

The extractor returns candidates only.  It does NOT probe liveness; that is
the HTTP probe's job.  Dead references (e.g. "/api/promo/banner") are
intentionally included so the probe can label them correctly.
"""

import re
from urllib.parse import urlsplit

from surfacelens.models import Evidence, Finding, Source
from surfacelens.utils.paths import normalize_path

# Matches:  const|let|var  IDENTIFIER  =  "value"  or  'value'
_VAR_ASSIGN_RE = re.compile(
    r'\b(?:const|let|var)\s+(\w+)\s*=\s*(["\'])(/[^"\']*)\2'
)

# Matches a quoted string that starts with "/" — both single and double quotes.
_PLAIN_PATH_RE = re.compile(r'(["\'])(/[a-zA-Z0-9_/.-]+)\1')

# Matches:  IDENTIFIER  +  "suffix"  or  'suffix'
_CONCAT_RE = re.compile(r'\b(\w+)\s*\+\s*(["\'])(/[a-zA-Z0-9_/.-]+)\2')


_STATIC_EXTENSIONS = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".map", ".webp", ".avif",
    ".mp4", ".mp3", ".pdf", ".zip", ".tar", ".gz"
)


def _looks_like_path(s: str) -> bool:
    """Return True if s is plausibly an API path rather than a MIME type,
    static file asset, or file extension string."""
    # Must start with "/" and contain at least one more segment.
    if not s.startswith("/") or s.count("/") < 2:
        return False
    # Skip things like "//" (protocol-relative) or strings with spaces.
    if "//" in s or " " in s:
        return False
    # Skip placeholder/documentation patterns like "/api/..."
    if "..." in s:
        return False
    # Skip static frontend assets (scripts, stylesheets, images, fonts)
    lower = s.lower().split("?", 1)[0].split("#", 1)[0]
    if any(lower.endswith(ext) for ext in _STATIC_EXTENSIONS):
        return False
    return True


def extract_paths(js_text: str) -> list[str]:
    """Return deduplicated, normalised candidate API paths found in *js_text*.

    Paths are candidates only — liveness is determined by the HTTP probe.
    """
    # --- Step 1: collect string-constant variable assignments -----------------
    # e.g.  const API_BASE = "/api"
    string_vars: dict[str, str] = {}
    for match in _VAR_ASSIGN_RE.finditer(js_text):
        name, _quote, value = match.group(1), match.group(2), match.group(3)
        string_vars[name] = value

    # --- Step 2: variable-concatenated paths ----------------------------------
    # e.g.  API_BASE + "/mobile/settings"
    # Collect these first and track their positions to exclude from plain literals
    candidates: list[str] = []
    concat_string_positions: set[tuple[int, int]] = set()

    for match in _CONCAT_RE.finditer(js_text):
        var_name, _quote, suffix = match.group(1), match.group(2), match.group(3)
        if var_name in string_vars:
            combined = string_vars[var_name].rstrip("/") + suffix
            if _looks_like_path(combined):
                candidates.append(combined)
                # Track the position of the suffix string so we don't add it again
                concat_string_positions.add((match.start(3), match.end(3)))

    # --- Step 3: plain string literals ----------------------------------------
    for match in _PLAIN_PATH_RE.finditer(js_text):
        path = match.group(2)
        # Skip if this string is part of a concatenation we already processed
        path_start = match.start(2)
        path_end = match.end(2)
        if (path_start, path_end) in concat_string_positions:
            continue
        if _looks_like_path(path):
            candidates.append(path)

    # --- Step 4: normalise and deduplicate ------------------------------------
    seen: set[str] = set()
    result: list[str] = []
    for raw in candidates:
        normalised = normalize_path(raw)
        if normalised not in seen:
            seen.add(normalised)
            result.append(normalised)

    return result


def extract(
    js_text: str,
    host: str = "unknown",
    asset: str = "unknown",
    js_url: str = "",
) -> list[Finding]:
    """Return one :class:`Finding` per candidate path extracted from *js_text*.

    Args:
        js_text: Raw JavaScript source.
        host:    The host the JS was served from (used to populate Finding fields).
        asset:   The asset identifier (usually the same as host).
        js_url:  URL the JS file was fetched from, stored in evidence for traceability.

    Returns:
        A list of :class:`Finding` objects with ``source=Source.JAVASCRIPT``
        and ``status=None`` (liveness unknown at extraction time).
    """
    paths = extract_paths(js_text)
    findings: list[Finding] = []

    for path in paths:
        evidence_detail = f"Found in JS: {path}"
        if js_url:
            evidence_detail += f" (source: {js_url})"

        findings.append(
            Finding(
                asset=asset,
                host=host,
                path=path,
                method="GET",
                source=Source.JAVASCRIPT,
                status=None,       # probe decides liveness
                documented=None,   # OpenAPI comparison decides this
                evidence=[
                    Evidence(
                        source=Source.JAVASCRIPT,
                        detail=evidence_detail,
                        raw={"js_url": js_url} if js_url else {},
                    )
                ],
            )
        )

    return findings
