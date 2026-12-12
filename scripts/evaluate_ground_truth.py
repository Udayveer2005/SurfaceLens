"""End-to-end ground-truth evaluation script for SurfaceLens.

Runs the full two-phase pipeline (recon -> keyword review -> deep scan ->
dead-JS pruning -> correlation -> risk scoring) against the Docker test target
and compares every result against docs/ground-truth.md.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from surfacelens.backend.review import build_deep_wordlist, merge_wordlist
from surfacelens.correlation import CorrelatedFinding, EndpointCategory, correlate
from surfacelens.discovery.deep_scan import deep_scan
from surfacelens.discovery.keywords import extract_keywords
from surfacelens.discovery.recon import recon
from surfacelens.models import Source
from surfacelens.openapi.spec import canonical_path, documented_endpoints, load_spec_text


@dataclass(frozen=True)
class GroundTruthCase:
    method: str
    path: str
    expected_live: bool
    documented: bool
    expected_category: str | None  # None when endpoint must NOT be reported live
    notes: str


GROUND_TRUTH_CASES: tuple[GroundTruthCase, ...] = (
    GroundTruthCase("GET", "/api/users", True, True, "aligned", "Documented"),
    GroundTruthCase("GET", "/api/users/{param}", True, True, "aligned", "Documented (path parameter)"),
    GroundTruthCase("GET", "/api/orders", True, True, "aligned", "Documented"),
    GroundTruthCase("POST", "/api/orders", True, True, "aligned", "Documented (POST method)"),
    GroundTruthCase("GET", "/api/products", True, True, "aligned", "Documented"),
    GroundTruthCase("GET", "/api/reports", False, True, "documented_not_observed", "Documented, returns 404"),
    GroundTruthCase("DELETE", "/api/users/{param}", True, False, "drift", "Undocumented DELETE method"),
    GroundTruthCase("GET", "/api/v1/users", True, False, "legacy", "Legacy v1"),
    GroundTruthCase("GET", "/api/v1/orders", True, False, "legacy", "Legacy v1"),
    GroundTruthCase("GET", "/api/v2/users", True, False, "legacy", "Newer undocumented v2 version"),
    GroundTruthCase("GET", "/api/internal/config", True, False, "shadow", "Shadow internal config"),
    GroundTruthCase("GET", "/api/internal/metrics", True, False, "shadow", "Shadow internal metrics"),
    GroundTruthCase("GET", "/api/admin/debug", True, False, "shadow", "Protected shadow (401 kept)"),
    GroundTruthCase("GET", "/api/mobile/profile", True, False, "shadow", "JS-only mobile profile"),
    GroundTruthCase("GET", "/api/mobile/settings", True, False, "shadow", "Variable-built JS mobile settings"),
    GroundTruthCase("GET", "/api/promo/banner", False, False, None, "Dead JS reference (404, must NOT be live)"),
    GroundTruthCase("GET", "/health", True, False, "unknown", "Benign undocumented health endpoint"),
)


def run_full_pipeline(
    target_url: str = "http://localhost:8000",
    spec_path: Path = Path("test-environment/api-target/openapi.yaml"),
    bundled_list: str = "small",
    max_requests: int = 5000,
) -> tuple[list[CorrelatedFinding], dict]:
    """Execute the full SurfaceLens discovery, correlation, and risk pipeline."""
    spec_doc = load_spec_text(spec_path.read_text(encoding="utf-8"), spec_path.name)
    spec_paths = [path for _method, path in documented_endpoints(spec_doc)]

    recon_findings, metadata = recon(target_url, timeout=8.0, max_pages=10)
    keywords = [item["keyword"] for item in extract_keywords(recon_findings, metadata)]
    merged = merge_wordlist(bundled_list, keywords, [])
    discovered = [f.path for f in recon_findings if f.path]
    generated = build_deep_wordlist(merged, discovered, spec_paths)

    raw_deep, telemetry = deep_scan(
        target_url,
        generated,
        timeout=8.0,
        delay=0.0,
        max_requests=max_requests,
    )

    tested_paths = set(generated[:max_requests])
    alive_tested_paths = {f.path for f in raw_deep}
    filtered_recon = [
        f
        for f in recon_findings
        if not (f.source == Source.JAVASCRIPT and f.path in tested_paths and f.path not in alive_tested_paths)
    ]

    correlated = correlate(filtered_recon + raw_deep, spec_path, spec_doc)
    return correlated, {
        "recon_count": len(recon_findings),
        "keywords": keywords,
        "generated_candidates": len(generated),
        "telemetry": telemetry,
    }


def evaluate_against_ground_truth(
    correlated: Iterable[CorrelatedFinding],
    cases: Iterable[GroundTruthCase] = GROUND_TRUTH_CASES,
) -> dict:
    """Compare correlated findings against ground-truth expectations."""
    by_key: dict[tuple[str, str], CorrelatedFinding] = {
        (cf.method.upper(), canonical_path(cf.path)): cf for cf in correlated
    }
    expected_keys = {(case.method.upper(), case.path) for case in cases}

    rows = []
    matched = 0
    false_negatives = []

    for case in cases:
        key = (case.method.upper(), case.path)
        cf = by_key.get(key)
        if case.expected_category is None:
            passed = cf is None
            actual_cat = cf.category.value if cf else "excluded (not live)"
            actual_status = cf.primary_status if cf else None
            actual_risk = f"{cf.risk.level.value} ({cf.risk.score})" if cf and cf.risk else "-"
            sources = cf.sources if cf else []
        else:
            passed = cf is not None and cf.category.value == case.expected_category
            actual_cat = cf.category.value if cf else "missing"
            actual_status = cf.primary_status if cf else None
            actual_risk = f"{cf.risk.level.value} ({cf.risk.score})" if cf and cf.risk else "-"
            sources = cf.sources if cf else []
            if not passed:
                false_negatives.append({
                    "method": case.method,
                    "path": case.path,
                    "expected": case.expected_category,
                    "actual": actual_cat,
                    "notes": case.notes,
                })

        if passed:
            matched += 1

        rows.append({
            "method": case.method,
            "path": case.path,
            "expected": case.expected_category or "excluded",
            "actual": actual_cat,
            "status": actual_status,
            "risk": actual_risk,
            "sources": sources,
            "match": passed,
            "notes": case.notes,
        })

    # Extras that are not in ground-truth (excluding expected infrastructure paths like / and /openapi.yaml)
    benign_infra = {("GET", "/"), ("GET", "/openapi.yaml")}
    extras = []
    for key, cf in sorted(by_key.items()):
        if key not in expected_keys and key not in benign_infra:
            extras.append({
                "method": cf.method,
                "path": cf.path,
                "category": cf.category.value,
                "status": cf.primary_status,
                "risk": f"{cf.risk.level.value} ({cf.risk.score})" if cf.risk else "-",
                "sources": cf.sources,
            })

    total = len(rows)
    return {
        "total_cases": total,
        "matched_cases": matched,
        "accuracy_pct": round((matched / total) * 100, 1) if total else 0.0,
        "rows": rows,
        "false_negatives": false_negatives,
        "extra_findings": extras,
    }


def format_markdown_report(result: dict) -> str:
    """Format evaluation metrics and tables as Markdown."""
    lines = [
        f"**Accuracy:** {result['matched_cases']}/{result['total_cases']} ({result['accuracy_pct']}%)",
        "",
        "| Method | Endpoint | Expected | Actual | Status | Risk | Match |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in result["rows"]:
        status = str(row["status"]) if row["status"] is not None else "—"
        match_str = "PASS" if row["match"] else "FAIL"
        lines.append(
            f"| {row['method']} | `{row['path']}` | `{row['expected']}` | `{row['actual']}` | {status} | {row['risk']} | {match_str} |"
        )

    if result["extra_findings"]:
        lines.extend([
            "",
            f"### Extra / False-Positive Findings ({len(result['extra_findings'])})",
            "| Method | Endpoint | Category | Status | Risk | Sources |",
            "|---|---|---|---|---|---|",
        ])
        for extra in result["extra_findings"]:
            status = str(extra["status"]) if extra["status"] is not None else "—"
            lines.append(
                f"| {extra['method']} | `{extra['path']}` | `{extra['category']}` | {status} | {extra['risk']} | {', '.join(extra['sources'])} |"
            )

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate SurfaceLens against docs/ground-truth.md")
    parser.add_argument("--target", default="http://localhost:8000", help="Target base URL")
    parser.add_argument("--spec", default="test-environment/api-target/openapi.yaml", help="OpenAPI spec path")
    parser.add_argument("--json", action="store_true", help="Print JSON output instead of Markdown")
    args = parser.parse_args()

    correlated, stats = run_full_pipeline(args.target, Path(args.spec))
    eval_result = evaluate_against_ground_truth(correlated)
    eval_result["pipeline_stats"] = stats

    if args.json:
        print(json.dumps(eval_result, indent=2))
    else:
        print(format_markdown_report(eval_result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
