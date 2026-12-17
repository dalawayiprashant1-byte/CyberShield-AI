from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class IndicatorItem:
    id: str
    dedup_key: str
    correlation_group: str
    title: str
    description: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    weight: float
    confidence: float
    source_reliability: float
    freshness_factor: float
    engine: str
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "dedup_key": self.dedup_key,
            "correlation_group": self.correlation_group,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "weight": round(self.weight, 2),
            "confidence": round(self.confidence, 3),
            "source_reliability": round(self.source_reliability, 3),
            "freshness_factor": round(self.freshness_factor, 3),
            "engine": self.engine,
            "evidence": self.evidence,
        }


@dataclass
class EngineCheckResult:
    engine_id: str
    engine_name: str
    status: Literal["completed", "unavailable", "skipped", "error"]
    source: str
    confidence: float
    raw_summary: str
    indicators: list[IndicatorItem] = field(default_factory=list)
    error_reason: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    checked_at: datetime = field(default_factory=utcnow)

    def to_engine_report(self) -> dict[str, Any]:
        return {
            "engine_id": self.engine_id,
            "engine_name": self.engine_name,
            "status": self.status,
            "source": self.source,
            "checked_at": self.checked_at,
            "confidence": round(self.confidence, 3),
            "findings_count": len(self.indicators),
            "raw_summary": self.raw_summary,
            "error_reason": self.error_reason,
            "metadata": self.metadata,
        }
