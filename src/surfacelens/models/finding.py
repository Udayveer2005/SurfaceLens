
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Source(str, Enum):
    DNS = "dns"
    HTTP = "http_probe"
    BROWSER = "browser"
    JAVASCRIPT = "javascript"
    ENUMERATION = "enumeration"
    OPENAPI = "openapi"


class Environment(str, Enum):
    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"
    TEST = "test"
    UNKNOWN = "unknown"


class Evidence(BaseModel):
    source: Source
    detail: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    raw: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    asset: str
    host: str
    path: str | None = None
    method: str = "GET"
    source: Source
    status: int | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    environment: Environment = Environment.UNKNOWN
    version: str | None = None
    documented: bool | None = None
    evidence: list[Evidence] = Field(default_factory=list)