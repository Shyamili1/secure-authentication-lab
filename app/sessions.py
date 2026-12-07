"""Server-side session persistence and secure cookie helpers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import UserSession, utc_now
from app.security import generate_session_token, hash_session_token


def _ensure_utc(dt: datetime) -> datetime:
    """Normalize naive datetimes (common in SQLite) to UTC-aware datetimes."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def create_session(db: Session, user_id: int, settings: Settings) -> tuple[str, UserSession]:
    """Create a new server-side session storing only the SHA-256 hash of the token."""
    raw_token = generate_session_token()
    token_hash = hash_session_token(raw_token)
    now = utc_now()
    expires_at = now + timedelta(minutes=settings.session_ttl_minutes)

    db_session = UserSession(
        user_id=user_id,
        token_hash=token_hash,
        created_at=now,
        expires_at=expires_at,
        revoked=False,
    )
    db.add(db_session)
    db.commit()
    db.refresh(db_session)
    return raw_token, db_session


def get_valid_session(db: Session, raw_token: str | None) -> UserSession | None:
    """Look up a session by raw token and verify it is active and unexpired."""
    if not raw_token:
        return None

    token_hash = hash_session_token(raw_token)
    stmt = select(UserSession).where(UserSession.token_hash == token_hash)
    db_session = db.execute(stmt).scalar_one_or_none()
    if db_session is None or db_session.revoked:
        return None

    if _ensure_utc(db_session.expires_at) <= utc_now():
        return None

    return db_session


def revoke_session(db: Session, raw_token: str | None) -> bool:
    """Invalidate a server-side session record on logout."""
    if not raw_token:
        return False

    token_hash = hash_session_token(raw_token)
    stmt = select(UserSession).where(UserSession.token_hash == token_hash)
    db_session = db.execute(stmt).scalar_one_or_none()
    if db_session is None:
        return False

    db_session.revoked = True
    db.commit()
    return True


def set_session_cookies(
    response: Response,
    raw_token: str,
    csrf_token: str,
    settings: Settings,
) -> None:
    """Attach HttpOnly session cookie and readable CSRF double-submit cookie."""
    max_age_seconds = settings.session_ttl_minutes * 60
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        max_age=max_age_seconds,
        path="/",
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
    )
    if settings.csrf_enabled:
        response.set_cookie(
            key=settings.csrf_cookie_name,
            value=csrf_token,
            max_age=max_age_seconds,
            path="/",
            httponly=False,
            secure=settings.cookie_secure,
            samesite=settings.cookie_samesite,
        )


def clear_session_cookies(response: Response, settings: Settings) -> None:
    """Clear session and CSRF cookies from the client browser."""
    response.delete_cookie(
        key=settings.session_cookie_name,
        path="/",
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
    )
    if settings.csrf_enabled:
        response.delete_cookie(
            key=settings.csrf_cookie_name,
            path="/",
            httponly=False,
            secure=settings.cookie_secure,
            samesite=settings.cookie_samesite,
        )
