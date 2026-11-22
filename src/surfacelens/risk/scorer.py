"""Deterministic and explainable exposure risk scoring engine."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from surfacelens.risk.models import RiskLevel, RiskScore

if TYPE_CHECKING:
    from surfacelens.correlation.models import CorrelatedFinding

# Paths recognized as benign utility, health check, or documentation endpoints
BENIGN_PATHS = {
    "/",
    "/health",
    "/healthz",
    "/ready",
    "/live",
    "/livez",
    "/status",
    "/ping",
    "/favicon.ico",
    "/robots.txt",
    "/sitemap.xml",
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/docs",
    "/redoc",
}

# High sensitivity administrative, internal, and debugging paths
HIGH_SENSITIVITY_KEYWORDS = (
    "/admin",
    "/internal",
    "/debug",
    "/config",
    "/actuator",
    "/env",
    "/metrics",
    "/keys",
    "/tokens",
    "/secret",
)

# Medium sensitivity data, credentials, and financial paths
DATA_SENSITIVITY_KEYWORDS = (
    "/user",
    "/users",
    "/account",
    "/accounts",
    "/order",
    "/orders",
    "/billing",
    "/payment",
    "/auth",
    "/login",
    "/session",
    "/credential",
)


def score_endpoint(finding: CorrelatedFinding) -> RiskScore:
    """Calculate an explainable exposure score (0-100) for a correlated endpoint.

    Prioritizes exposure and attack surface visibility, not vulnerability severity.
    """
    path_lower = (finding.path or "").strip().lower()

    # 1. Benign paths are immediately capped to INFO
    if path_lower in BENIGN_PATHS or any(path_lower.endswith(ext) for ext in (".json", ".yaml", ".ico", ".txt")):
        if any(keyword in path_lower for keyword in ("/openapi", "/swagger", "/health", "/ready", "/status", "/robots", "/sitemap")):
            return RiskScore(
                score=0,
                level=RiskLevel.INFO,
                reasons=["Benign utility, health check, or documentation endpoint"],
                factors={"benign_endpoint": 0},
            )

    score = 0
    factors: dict[str, int] = {}
    reasons: list[str] = []

    # 2. Category baseline
    cat_val = finding.category.value if hasattr(finding.category, "value") else str(finding.category)
    if cat_val == "shadow":
        score += 40
        factors["shadow_category"] = 40
        reasons.append("Undocumented live endpoint (Shadow API)")
    elif cat_val == "legacy":
        score += 30
        factors["legacy_category"] = 30
        ver_text = f" ({finding.version})" if finding.version else ""
        reasons.append(f"Outdated API version{ver_text} still active")
    elif cat_val == "drift":
        score += 25
        factors["drift_category"] = 25
        reasons.append(f"Undocumented method {finding.method} on documented path (Specification Drift)")
    elif cat_val == "documented_not_observed":
        score += 10
        factors["spec_gap_category"] = 10
        reasons.append("Documented in specification but not observed live (Spec Gap)")
    elif cat_val == "aligned":
        score += 5
        factors["aligned_category"] = 5
        reasons.append("Documented endpoint matching OpenAPI specification")
    else:
        score += 15
        factors["unknown_category"] = 15
        reasons.append("Undetermined documentation status")

    # 3. Path sensitivity keywords
    if any(keyword in path_lower for keyword in HIGH_SENSITIVITY_KEYWORDS):
        score += 25
        factors["high_sensitivity_path"] = 25
        reasons.append("High-sensitivity path keyword detected (admin/internal/debug/config)")
    elif any(keyword in path_lower for keyword in DATA_SENSITIVITY_KEYWORDS):
        score += 15
        factors["data_sensitivity_path"] = 15
        reasons.append("Sensitive data, user, or authentication keyword in path")

    # 4. Authentication / Reachability
    primary_status = finding.primary_status
    if primary_status == 200:
        if cat_val in ("shadow", "legacy") or "high_sensitivity_path" in factors:
            score += 15
            factors["unauthenticated_access"] = 15
            reasons.append("Reachable without authentication (HTTP 200 OK)")
    elif primary_status in (401, 403):
        damping = -15
        score += damping
        factors["authentication_enforced"] = damping
        reasons.append("Access protected by authentication/authorization (HTTP 401/403)")

    # 5. Multi-source corroboration
    if finding.source_count >= 2:
        score += 10
        factors["multi_source_corroboration"] = 10
        reasons.append(f"Corroborated across {finding.source_count} independent discovery sources")

    # 6. Environmental risk check
    for raw in getattr(finding, "findings", []):
        env_val = getattr(raw, "environment", None)
        if env_val:
            env_str = env_val.value if hasattr(env_val, "value") else str(env_val)
            if env_str not in ("production", "unknown"):
                score += 15
                factors["non_production_environment"] = 15
                reasons.append(f"Non-production environment marker ({env_str}) exposed on active surface")
                break

    # 7. Clamp score to 0..100
    final_score = max(0, min(100, score))

    # 8. Determine RiskLevel
    if final_score >= 80:
        level = RiskLevel.CRITICAL
    elif final_score >= 60:
        level = RiskLevel.HIGH
    elif final_score >= 35:
        level = RiskLevel.MEDIUM
    elif final_score >= 10:
        level = RiskLevel.LOW
    else:
        level = RiskLevel.INFO

    return RiskScore(score=final_score, level=level, reasons=reasons, factors=factors)
