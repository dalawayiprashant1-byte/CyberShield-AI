from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, EmailStr, Field, field_validator


class RegisterRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    preferred_language: Literal["en", "kn", "hi"] = "en"
    save_scan_history: bool = True
    allow_external_intel: bool = False

    @field_validator("password")
    @classmethod
    def check_password_strength(cls, v: str) -> str:
        if not any(c.isupper() for c in v) or not any(c.islower() for c in v) or not any(
            c.isdigit() for c in v
        ):
            raise ValueError(
                "Password must contain at least one uppercase letter, one lowercase letter, and one digit."
            )
        return v


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=10)


class VerifyEmailRequest(BaseModel):
    token: str = Field(min_length=10)


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirmRequest(BaseModel):
    token: str = Field(min_length=10)
    new_password: str = Field(min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def check_password_strength(cls, v: str) -> str:
        if not any(c.isupper() for c in v) or not any(c.islower() for c in v) or not any(
            c.isdigit() for c in v
        ):
            raise ValueError(
                "Password must contain at least one uppercase letter, one lowercase letter, and one digit."
            )
        return v


class ProfileUpdateRequest(BaseModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=120)
    preferred_language: Literal["en", "kn", "hi"] | None = None
    save_scan_history: bool | None = None
    allow_external_intel: bool | None = None


class UserPublic(BaseModel):
    id: str
    email: str
    full_name: str
    role: str
    preferred_language: str
    is_active: bool
    is_verified: bool
    save_scan_history: bool
    allow_external_intel: bool
    created_at: datetime


class AuthResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_at: datetime
    user: UserPublic
    verification_token_preview: str | None = None


class SessionOut(BaseModel):
    id: str
    ip_address: str
    user_agent: str
    revoked: bool
    expires_at: datetime
    created_at: datetime
