from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


ScanType = Literal["url", "pdf", "image", "video", "phone", "message", "qr", "upi"]
RiskCategory = Literal["LOW_RISK", "CAUTION", "MEDIUM_RISK", "HIGH_RISK", "CRITICAL_RISK"]
EngineStatus = Literal["completed", "unavailable", "skipped", "error"]


class ThreatIndicator(BaseModel):
    id: str
    dedup_key: str
    correlation_group: str
    title: str
    description: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    weight: float = Field(ge=0.0, le=100.0)
    confidence: float = Field(ge=0.0, le=1.0)
    source_reliability: float = Field(ge=0.0, le=1.0)
    freshness_factor: float = Field(ge=0.0, le=1.0)
    engine: str
    evidence: str


class EngineReport(BaseModel):
    engine_id: str
    engine_name: str
    status: EngineStatus
    source: str
    checked_at: datetime
    confidence: float = Field(ge=0.0, le=1.0)
    findings_count: int = 0
    raw_summary: str
    error_reason: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class SolutionGuidance(BaseModel):
    what_happened: str
    why_suspicious: str
    what_to_avoid: list[str]
    immediate_actions: list[str]
    whom_to_contact: list[str]
    where_to_report: list[str]


class MultilingualSolution(BaseModel):
    en: SolutionGuidance
    kn: SolutionGuidance
    hi: SolutionGuidance


class AIAnalysisOut(BaseModel):
    provider: str
    mode: Literal["live_ai", "local_deterministic_fallback"]
    scam_category: str
    confidence: float = Field(ge=0.0, le=1.0)
    manipulation_tactics: list[str] = Field(default_factory=list)
    summary_en: str
    summary_kn: str
    summary_hi: str
    error_reason: str | None = None


class ScanResultResponse(BaseModel):
    id: str
    scan_ref: str
    scan_type: ScanType
    title: str
    input_summary: str
    risk_score: int = Field(ge=0, le=100)
    risk_category: RiskCategory
    risk_color: Literal["green", "yellow_green", "orange", "red", "dark_red"]
    risk_label: str
    confidence_level: Literal["Low", "Medium", "High"]
    scam_category: str
    summary_en: str
    summary_kn: str
    summary_hi: str
    indicators: list[ThreatIndicator]
    engines: list[EngineReport]
    sources_checked: list[str]
    sources_unavailable: list[str]
    recommendations: MultilingualSolution
    ai_analysis: AIAnalysisOut
    uncertainty_notice: str
    disclaimer: str
    external_intel_used: bool
    saved_by_user: bool
    created_at: datetime


class URLScanRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)
    allow_external_lookup: bool = False
    save_to_history: bool = True


class PhoneScanRequest(BaseModel):
    phone_number: str = Field(min_length=4, max_length=32)
    country_hint: str = Field(default="IN", min_length=2, max_length=4)
    save_to_history: bool = True


class MessageScanRequest(BaseModel):
    content: str = Field(min_length=3, max_length=15000)
    channel: Literal["sms", "whatsapp", "email", "telegram", "social", "other"] = "sms"
    sender: str | None = Field(default=None, max_length=255)
    allow_external_lookup: bool = False
    save_to_history: bool = True


class UPIScanRequest(BaseModel):
    upi_id: str = Field(min_length=4, max_length=160)
    request_type: Literal["pay", "collect", "qr", "unknown"] = "unknown"
    amount_inr: float | None = Field(default=None, ge=0.0, le=10000000.0)
    note: str | None = Field(default=None, max_length=255)
    save_to_history: bool = True


class ScanJobStatusResponse(BaseModel):
    job_id: str
    status: Literal["queued", "processing", "completed", "failed"]
    progress: int
    status_message: str
    scan_type: str
    result: ScanResultResponse | None = None
    error_message: str | None = None


class ChatTurn(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=2500)


class AssistantQuestionRequest(BaseModel):
    scan_ref: str | None = Field(default=None, max_length=32)
    question: str = Field(min_length=1, max_length=1500)
    language: Literal["en", "kn", "hi"] = "en"
    history: list[ChatTurn] = Field(default_factory=list, max_length=20)


class AssistantAnswerResponse(BaseModel):
    answer: str
    language: Literal["en", "kn", "hi"]
    mode: Literal["live_ai", "local_deterministic_fallback"]
    provider: str
    grounded_in_scan_ref: str | None = None
    safety_reminder: str
    suggested_replies: list[str] = Field(default_factory=list)
