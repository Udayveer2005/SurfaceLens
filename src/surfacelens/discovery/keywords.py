"""Extract reviewable keyword candidates from Phase 1 recon evidence."""

import re
from collections import defaultdict
from collections.abc import Iterable

from surfacelens.models import Finding

_STOP_WORDS = {
    "a", "an", "and", "api", "app", "asset", "assets", "com", "css", "data",
    "dev", "file", "from", "get", "html", "http", "https", "image", "images",
    "js", "json", "map", "of", "on", "page", "post", "put", "response", "src",
    "static", "the", "to", "url", "v", "www", "xml", "yaml", "yml",
    "wp", "content", "themes", "includes", "plugins", "jquery", "bootstrap",
    "min", "bundle", "dist", "vendor", "node", "modules",
}
_HASH_RE = re.compile(r"^(?:[a-f0-9]{8,}|[a-z0-9]*\d[a-z0-9]*\d[a-z0-9]*)$", re.IGNORECASE)
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_TOKEN_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9]*")


def _is_candidate(token: str) -> bool:
    return bool(token) and token not in _STOP_WORDS and not token.isdigit() and not _HASH_RE.fullmatch(token)


def _singular_plural(token: str) -> set[str]:
    forms = {token}
    if token.endswith("ies") and len(token) > 3:
        forms.add(token[:-3] + "y")
    elif token.endswith(("s", "x", "z", "ch", "sh")) and not token.endswith(("ss", "us", "is")):
        forms.add(token[:-1] if token.endswith("s") else token)
    elif not token.endswith("s"):
        forms.add(token + ("es" if token.endswith(("s", "x", "z", "ch", "sh")) else "s"))
    return forms


def normalize_tokens(value: str) -> set[str]:
    """Normalize one input string into keyword tokens and simple variants."""
    value = _CAMEL_RE.sub(" ", value)
    tokens: set[str] = set()
    for raw in _TOKEN_RE.findall(value):
        token = raw.lower()
        if _is_candidate(token):
            tokens.update(form for form in _singular_plural(token) if _is_candidate(form))
    return tokens


def _add(values: Iterable[str], source: str, counts: dict[str, int], sources: dict[str, set[str]]) -> None:
    for value in values:
        for token in normalize_tokens(value):
            counts[token] += 1
            sources[token].add(source)


def extract_keywords(findings: Iterable[Finding], metadata: dict | None = None) -> list[dict]:
    """Return sorted keyword records with occurrence counts and provenance."""
    counts: dict[str, int] = defaultdict(int)
    sources: dict[str, set[str]] = defaultdict(set)
    metadata = metadata or {}

    for finding in findings:
        if finding.path:
            _add([finding.path], "path", counts, sources)

    _add(metadata.get("json_keys", []), "json", counts, sources)
    _add(metadata.get("js_paths", []), "javascript", counts, sources)
    _add(metadata.get("sitemap_paths", []), "sitemap", counts, sources)
    _add([metadata["page_title"]] if metadata.get("page_title") else [], "page_title", counts, sources)
    _add(metadata.get("link_text", []), "link_text", counts, sources)

    return [
        {"keyword": keyword, "count": counts[keyword], "sources": sorted(sources[keyword])}
        for keyword in sorted(counts)
    ]
