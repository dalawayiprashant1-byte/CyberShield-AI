from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT_DIR = Path(__file__).resolve().parents[3]
BACKEND_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Application settings loaded safely from environment variables."""

    model_config = SettingsConfigDict(
        env_file=str(ROOT_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    app_name: str = "CyberShield AI"
    app_env: Literal["development", "staging", "production", "test"] = "development"
    debug: bool = False
    secret_key: str = "dev-only-change-me-in-production-use-64-hex-chars"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    refresh_token_expire_days: int = 7
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Database
    database_url: str = f"sqlite:///{(BACKEND_DIR / 'cybershield.db').as_posix()}"

    # Storage & Retention
    upload_dir: str = str(BACKEND_DIR / "storage" / "uploads")
    report_dir: str = str(BACKEND_DIR / "storage" / "reports")
    max_upload_size_mb: int = 20
    max_video_size_mb: int = 40
    guest_scan_retention_hours: int = 24
    default_user_retention_days: int = 30

    # Security & SSRF
    allow_active_url_fetch: bool = False
    allow_live_advisory_fetch: bool = False
    url_fetch_timeout_seconds: int = 5
    max_redirect_hops: int = 4
    rate_limit_per_minute: int = 90
    scan_rate_limit_per_minute: int = 20
    auth_rate_limit_per_minute: int = 10

    # Configurable AI Integration
    ai_provider: Literal["none", "gemini", "openai", "openai_compatible"] = "none"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    ai_api_base_url: str = ""
    ai_timeout_seconds: int = 15

    # External Threat Intelligence & Binary Engines
    google_safe_browsing_api_key: str = ""
    virustotal_api_key: str = ""
    clamav_enabled: bool = False
    clamav_host: str = "127.0.0.1"
    clamav_port: int = 3310
    tesseract_cmd: str = ""
    whisper_api_enabled: bool = False
    official_advisory_url: str = "https://www.cert-in.org.in/"

    # Optional SMTP
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "noreply@cybershield.local"

    # Optional initial admin bootstrap
    admin_bootstrap_email: str = ""
    admin_bootstrap_password: str = ""

    @field_validator("secret_key")
    @classmethod
    def warn_or_validate_secret(cls, v: str) -> str:
        if len(v.strip()) < 16:
            raise ValueError("SECRET_KEY must be at least 16 characters long")
        return v

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_size_mb * 1024 * 1024

    @property
    def max_video_bytes(self) -> int:
        return self.max_video_size_mb * 1024 * 1024

    @property
    def is_ai_configured(self) -> bool:
        if self.ai_provider == "gemini":
            return bool(self.gemini_api_key.strip())
        if self.ai_provider == "openai":
            return bool(self.openai_api_key.strip())
        if self.ai_provider == "openai_compatible":
            return bool(self.openai_api_key.strip() and self.ai_api_base_url.strip())
        return False

    def integration_status(self) -> dict[str, dict[str, object]]:
        """Return honest configuration status for every optional external integration."""
        import shutil

        tesseract_available = bool(
            (self.tesseract_cmd and Path(self.tesseract_cmd).exists())
            or shutil.which("tesseract")
        )
        return {
            "ai_llm": {
                "name": "Configurable AI Threat & Explanation Engine",
                "provider": self.ai_provider,
                "configured": self.is_ai_configured,
                "mode": "live_api" if self.is_ai_configured else "local_deterministic_fallback",
                "required_env": ["AI_PROVIDER", "GEMINI_API_KEY or OPENAI_API_KEY"],
            },
            "google_safe_browsing": {
                "name": "Google Safe Browsing v4",
                "configured": bool(self.google_safe_browsing_api_key.strip()),
                "mode": "live_api" if self.google_safe_browsing_api_key.strip() else "unconfigured",
                "required_env": ["GOOGLE_SAFE_BROWSING_API_KEY"],
            },
            "virustotal": {
                "name": "VirusTotal v3 Intelligence",
                "configured": bool(self.virustotal_api_key.strip()),
                "mode": "live_api" if self.virustotal_api_key.strip() else "unconfigured",
                "required_env": ["VIRUSTOTAL_API_KEY"],
            },
            "clamav": {
                "name": "ClamAV Malware Scanner",
                "configured": self.clamav_enabled,
                "mode": "daemon" if self.clamav_enabled else "unconfigured",
                "required_env": ["CLAMAV_ENABLED", "CLAMAV_HOST", "CLAMAV_PORT"],
            },
            "tesseract_ocr": {
                "name": "Tesseract OCR Text Extractor",
                "configured": tesseract_available,
                "mode": "local_binary" if tesseract_available else "unavailable_install_tesseract",
                "required_env": ["TESSERACT_CMD (or tesseract on PATH)"],
            },
            "whisper_stt": {
                "name": "Speech-to-Text Video Audio Transcription",
                "configured": bool(self.whisper_api_enabled and self.openai_api_key.strip()),
                "mode": "live_api"
                if (self.whisper_api_enabled and self.openai_api_key.strip())
                else "unconfigured",
                "required_env": ["WHISPER_API_ENABLED", "OPENAI_API_KEY"],
            },
            "smtp_email": {
                "name": "SMTP Verification & Password Reset Mailer",
                "configured": bool(self.smtp_host.strip() and self.smtp_user.strip()),
                "mode": "smtp" if (self.smtp_host.strip() and self.smtp_user.strip()) else "dev_token_fallback",
                "required_env": ["SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD"],
            },
        }


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    Path(settings.upload_dir).mkdir(parents=True, exist_ok=True)
    Path(settings.report_dir).mkdir(parents=True, exist_ok=True)
    return settings
