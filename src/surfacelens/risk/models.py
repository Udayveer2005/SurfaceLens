"""Risk scoring data models for SurfaceLens."""

from enum import Enum
from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    """Categorical exposure prioritization levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class RiskScore(BaseModel):
    """Explainable exposure score for a correlated endpoint."""
    score: int = Field(ge=0, le=100, description="Exposure score from 0 (benign) to 100 (critical)")
    level: RiskLevel = Field(description="Exposure level classification")
    reasons: list[str] = Field(default_factory=list, description="Human-readable contributing factors")
    factors: dict[str, int] = Field(default_factory=dict, description="Component score adjustments")

    def __str__(self) -> str:
        return f"{self.level.value.upper()} ({self.score}/100)"
