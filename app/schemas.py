"""Pydantic request and response schemas for strict server-side validation."""

from __future__ import annotations

import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

_COMMON_WEAK_PASSWORDS = {
    "password123!",
    "password1234!",
    "qwerty123456!",
    "admin123456!",
    "welcome12345!",
    "letmein12345!",
}
_SPECIAL_CHAR_RE = re.compile(r"[^A-Za-z0-9\s]")


class RegisterRequest(BaseModel):
    """Validated user registration payload."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr = Field(max_length=254)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email(cls, value: object) -> object:
        if not isinstance(value, str):
            return value
        cleaned = value.strip().lower()
        if not cleaned or len(cleaned) > 254:
            raise ValueError("Email must be between 1 and 254 characters.")
        return cleaned

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("Password must not be empty or whitespace only.")
        if value.lower() in _COMMON_WEAK_PASSWORDS:
            raise ValueError("Password is too common; choose a stronger password.")
        if not any(ch.isupper() for ch in value):
            raise ValueError("Password must include at least one uppercase letter.")
        if not any(ch.islower() for ch in value):
            raise ValueError("Password must include at least one lowercase letter.")
        if not any(ch.isdigit() for ch in value):
            raise ValueError("Password must include at least one digit.")
        if not _SPECIAL_CHAR_RE.search(value):
            raise ValueError("Password must include at least one special character.")
        return value


class LoginRequest(BaseModel):
    """Validated login payload (avoids leaking password-complexity policy)."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr = Field(max_length=254)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email(cls, value: object) -> object:
        if not isinstance(value, str):
            return value
        cleaned = value.strip().lower()
        if not cleaned or len(cleaned) > 254:
            raise ValueError("Email must be between 1 and 254 characters.")
        return cleaned

    @field_validator("password")
    @classmethod
    def reject_whitespace_only_password(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("Password must not be empty.")
        return value


class UserResponse(BaseModel):
    """Public user profile representation (excludes password_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    email: EmailStr
    is_active: bool
    created_at: datetime


class MessageResponse(BaseModel):
    """Generic status message response."""

    message: str


class HealthResponse(BaseModel):
    """Service health response."""

    status: str
    service: str
    database: str
