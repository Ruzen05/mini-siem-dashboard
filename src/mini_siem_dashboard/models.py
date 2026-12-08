"""Pydantic domain models for normalized SIEM events, correlation alerts, and queries."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "error", "warning", "info", "debug"]


class NormalizedEvent(BaseModel):
    """Unified log event collected from any script, syslog feed, or web service."""

    id: int | None = None
    source: str
    host: str = "localhost"
    severity: Severity = "info"
    actor_ip: str | None = None
    message: str
    tags: list[str] = Field(default_factory=list)
    raw: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class SiemAlert(BaseModel):
    """Alert generated when a correlation or signature rule fires."""

    id: int | None = None
    rule_name: str
    severity: Literal["critical", "high", "medium"]
    source: str
    actor_ip: str | None = None
    description: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class IngestBatchResult(BaseModel):
    """Summary returned after normalizing and indexing incoming log records."""

    events_ingested: int
    alerts_triggered: list[SiemAlert] = Field(default_factory=list)
