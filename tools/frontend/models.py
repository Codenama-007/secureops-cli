"""Shared Pydantic v2 models for Phase 1 frontend scanning."""

from typing import Literal
from pydantic import BaseModel, Field


Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["confirmed", "likely", "potential"]


class Finding(BaseModel):
    """Normalized security finding produced by all scanner modules."""

    id: str
    module: Literal["frontend", "backend", "browser_agent"] = "frontend"
    category: str = Field(description="OWASP Top 10 category")
    severity: Severity
    confidence: Confidence
    location: str
    evidence: str = Field(description="Redacted proof of the issue")
    description: str
    remediation: str
    references: list[str] = Field(default_factory=list)
    context: str | None = Field(default=None, description="code snippet around the match, redacted")
    triage: dict | None = None


class CrawlData(BaseModel):
    """Data collected from a target URL by the Selenium frontend collector."""

    url: str
    final_url: str
    status_code: int | None = None
    html: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: list[dict] = Field(default_factory=list)
    external_scripts: list[dict] = Field(default_factory=list)
    inline_scripts: list[str] = Field(default_factory=list)
    forms: list[dict] = Field(default_factory=list)
    local_storage: dict[str, str] = Field(default_factory=dict)
    session_storage: dict[str, str] = Field(default_factory=dict)
    resource_urls: list[str] = Field(default_factory=list)
    source_maps: list[str] = Field(default_factory=list)
