"""Environment-driven application configuration."""

from __future__ import annotations

import logging
import os
import secrets
from functools import lru_cache
from typing import Literal

from dotenv import load_dotenv
from pydantic import BaseModel, Field, field_validator

load_dotenv()

logger = logging.getLogger("auth_lab.config")

_PLACEHOLDER_PREFIX = "change-me"
_RUNTIME_DEV_SECRET = secrets.token_urlsafe(32)


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    return default


def _parse_origins(raw: str | None) -> list[str]:
    if not raw:
        return ["http://localhost:3000", "http://127.0.0.1:3000"]
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


class Settings(BaseModel):
    """Typed runtime configuration loaded from environment variables."""

    app_name: str = Field(default="Secure Authentication Lab")
    environment: Literal["development", "test", "production"] = Field(default="development")
    database_url: str = Field(default="sqlite:///./auth_lab.db")

    session_secret_key: str = Field(min_length=32)
    session_cookie_name: str = Field(default="session_id", min_length=1)
    session_ttl_minutes: int = Field(default=60, ge=1, le=10080)

    cookie_secure: bool = Field(default=False)
    cookie_samesite: Literal["lax", "strict", "none"] = Field(default="lax")

    csrf_enabled: bool = Field(default=True)
    csrf_cookie_name: str = Field(default="csrf_token", min_length=1)
    csrf_header_name: str = Field(default="X-CSRF-Token", min_length=1)

    login_rate_limit_max_attempts: int = Field(default=5, ge=1, le=1000)
    login_rate_limit_window_seconds: int = Field(default=60, ge=1, le=86400)

    allowed_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000"])

    @field_validator("cookie_samesite", mode="before")
    @classmethod
    def normalize_samesite(cls, value: str) -> str:
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("environment", mode="before")
    @classmethod
    def normalize_environment(cls, value: str) -> str:
        return value.strip().lower() if isinstance(value, str) else value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Build and validate settings from environment variables."""
    env = os.getenv("ENVIRONMENT", "development").strip().lower()
    raw_secret = os.getenv("SESSION_SECRET_KEY", "").strip()

    if not raw_secret or raw_secret.startswith(_PLACEHOLDER_PREFIX):
        if env == "production":
            raise RuntimeError(
                "SESSION_SECRET_KEY must be set to a strong random value in production."
            )
        logger.warning(
            "SESSION_SECRET_KEY not configured; using an ephemeral per-process development secret."
        )
        raw_secret = _RUNTIME_DEV_SECRET

    cookie_secure_default = env == "production"
    cookie_secure = _parse_bool(os.getenv("COOKIE_SECURE"), default=cookie_secure_default)
    if env == "production" and not cookie_secure:
        raise RuntimeError("COOKIE_SECURE must be true in production.")

    return Settings(
        app_name=os.getenv("APP_NAME", "Secure Authentication Lab"),
        environment=env,
        database_url=os.getenv("DATABASE_URL", "sqlite:///./auth_lab.db"),
        session_secret_key=raw_secret,
        session_cookie_name=os.getenv("SESSION_COOKIE_NAME", "session_id"),
        session_ttl_minutes=int(os.getenv("SESSION_TTL_MINUTES", "60")),
        cookie_secure=cookie_secure,
        cookie_samesite=os.getenv("COOKIE_SAMESITE", "lax"),
        csrf_enabled=_parse_bool(os.getenv("CSRF_ENABLED"), default=True),
        csrf_cookie_name=os.getenv("CSRF_COOKIE_NAME", "csrf_token"),
        csrf_header_name=os.getenv("CSRF_HEADER_NAME", "X-CSRF-Token"),
        login_rate_limit_max_attempts=int(os.getenv("LOGIN_RATE_LIMIT_MAX_ATTEMPTS", "5")),
        login_rate_limit_window_seconds=int(
            os.getenv("LOGIN_RATE_LIMIT_WINDOW_SECONDS", "60")
        ),
        allowed_origins=_parse_origins(os.getenv("ALLOWED_ORIGINS")),
    )
