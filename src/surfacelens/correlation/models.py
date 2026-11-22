"""
Correlation engine for SurfaceLens.

Merges findings from multiple discovery sources and classifies endpoints.
"""

from datetime import datetime, timezone
from enum import Enum
from typing import List

from pydantic import BaseModel, Field

from surfacelens.models import Finding
from surfacelens.risk.models import RiskScore


class EndpointCategory(str, Enum):
    """Classification categories for discovered endpoints."""
    ALIGNED = "aligned"                    # Documented and observed, matches spec
    SHADOW = "shadow"                      # Undocumented but live
    LEGACY = "legacy"                      # Undocumented, versioned path (v1, v2, etc.)
    DRIFT = "drift"                        # Method not in spec, or different behavior
    DOCUMENTED_NOT_OBSERVED = "documented_not_observed"  # In spec but not found live
    UNKNOWN = "unknown"                    # Cannot classify yet


class CorrelatedFinding(BaseModel):
    """
    Merged finding from multiple sources with classification.

    This is the output of correlation. Unlike Finding (raw observations),
    CorrelatedFinding includes conclusions about what the endpoint represents.
    """
    method: str
    path: str
    host: str
    asset: str

    # Classification
    category: EndpointCategory
    documented: bool | None = None
    confidence: float = Field(ge=0.0, le=1.0, default=1.0)

    # Evidence
    sources: List[str] = Field(default_factory=list)  # Which collectors found it
    source_count: int = 0                              # How many sources agree
    status_codes: List[int] = Field(default_factory=list)  # All observed status codes
    primary_status: int | None = None                 # Most common status

    # Raw findings that contributed to this
    findings: List[Finding] = Field(default_factory=list)

    # Metadata
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    version: str | None = None
    risk: RiskScore | None = None

    def __str__(self) -> str:
        return f"{self.category.value.upper()}: {self.method} {self.path} (sources: {self.source_count})"
