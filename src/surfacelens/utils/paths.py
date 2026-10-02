import re
from urllib.parse import urlsplit

_VERSION = re.compile(r"/(v\d+)(?:/|$)", re.IGNORECASE)


def normalize_path(path: str) -> str:
    """Lower-case, strip query/fragment and trailing slash."""
    path = urlsplit(path).path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    return path.lower()


def extract_version(path: str) -> str | None:
    m = _VERSION.search(path)
    return m.group(1).lower() if m else None