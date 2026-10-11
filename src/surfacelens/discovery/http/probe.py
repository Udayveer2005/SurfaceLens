import json
import sys
from urllib.parse import urlsplit

import httpx

from surfacelens.models import Evidence, Finding, Source
from surfacelens.utils.paths import extract_version, normalize_path

# Starting list of paths to try. Later stages add paths found by the
# crawler and the JavaScript extractor.
DEFAULT_PATHS = [
    "/", "/api/users", "/api/orders", "/api/products", "/api/reports",
    "/api/v1/users", "/api/v1/orders", "/api/v2/users",
    "/api/internal/config", "/api/internal/metrics", "/api/admin/debug",
    "/api/mobile/profile", "/api/mobile/settings", "/api/promo/banner",
    "/health", "/openapi.yaml",
]


def probe(base_url: str, paths: list[str] | None = None, timeout: float = 5.0) -> list[Finding]:
    host = urlsplit(base_url).netloc
    findings: list[Finding] = []

    with httpx.Client(base_url=base_url, timeout=timeout, follow_redirects=False) as client:
        for p in paths or DEFAULT_PATHS:
            response = client.get(p)

            # 404 means "nothing here", so we skip it.
            # 401 and 403 mean "something is here but protected", so we keep them.
            if response.status_code == 404:
                continue

            # Skip HTML responses (SPA fallback or static pages, not APIs)
            content_type = response.headers.get("content-type", "").lower()
            if "text/html" in content_type:
                continue

            path = normalize_path(p)
            findings.append(
                Finding(
                    asset=host,
                    host=host,
                    path=path,
                    method="GET",
                    source=Source.HTTP,
                    status=response.status_code,
                    version=extract_version(path),
                    evidence=[
                        Evidence(
                            source=Source.HTTP,
                            detail=f"GET {path} -> {response.status_code}",
                            raw={"content_type": response.headers.get("content-type")},
                        )
                    ],
                )
            )
    return findings


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"
    results = probe(target)
    print(json.dumps([f.model_dump(mode="json") for f in results], indent=2))