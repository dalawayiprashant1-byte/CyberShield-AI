from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, EmailStr, Field


class CommunityReportCreate(BaseModel):
    report_type: Literal["url", "phone", "message", "upi", "advertisement"]
    category: str = Field(min_length=2, max_length=64)
    target_value: str = Field(min_length=3, max_length=512)
    description: str = Field(min_length=10, max_length=3000)
    evidence_notes: str = Field(default="", max_length=2000)
    is_anonymous: bool = True


class CommunityReportOut(BaseModel):
    id: str
    report_type: str
    category: str
    masked_target: str
    description: str
    status: str
    is_verified_badge: bool
    verification_label: str
    report_count: int
    is_anonymous: bool
    moderator_notes: str | None = None
    created_at: datetime


class CommunityModerationUpdate(BaseModel):
    status: Literal["unverified", "under_review", "verified", "rejected", "duplicate"]
    moderator_notes: str = Field(default="", max_length=1000)


class VerifiedContactCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    institution_type: Literal["government_helpline", "cyber_police", "bank", "regulator", "npci_upi"]
    is_official_government: bool = False
    phone_number: str | None = Field(default=None, max_length=64)
    toll_free_number: str | None = Field(default=None, max_length=64)
    official_website: str = Field(min_length=5, max_length=255)
    reporting_portal: str | None = Field(default=None, max_length=255)
    state: str | None = Field(default=None, max_length=80)
    city: str | None = Field(default=None, max_length=80)
    services_description: str = Field(min_length=5, max_length=2000)
    source_url: str = Field(min_length=5, max_length=255)


class VerifiedContactOut(BaseModel):
    id: str
    name: str
    institution_type: str
    is_official_government: bool
    phone_number: str | None
    toll_free_number: str | None
    official_website: str
    reporting_portal: str | None
    state: str | None
    city: str | None
    services_description: str
    source_url: str
    verified_at: datetime


class ThreatAlertOut(BaseModel):
    id: str
    title: str
    category: str
    severity: str
    summary: str
    safety_recommendation: str
    source_name: str
    source_url: str
    is_official: bool
    published_at: datetime
    fetched_at: datetime


class FeedbackCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: EmailStr | None = None
    topic: Literal["feedback", "false_positive", "false_negative", "bug", "partnership"] = "feedback"
    scan_ref: str | None = Field(default=None, max_length=32)
    message: str = Field(min_length=10, max_length=3000)


class QuizSubmission(BaseModel):
    answers: dict[str, int]


class AdminUserUpdate(BaseModel):
    role: Literal["user", "moderator", "admin"] | None = None
    is_active: bool | None = None
    is_verified: bool | None = None
