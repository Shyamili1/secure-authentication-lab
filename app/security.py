"""Cryptographic helpers for Argon2id password hashing, session tokens, and CSRF."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from functools import lru_cache

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=19456,
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password against a stored Argon2id hash in constant-ish time."""
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


@lru_cache(maxsize=1)
def get_dummy_password_hash() -> str:
    """Return a precomputed Argon2id hash to equalize timing on unknown accounts."""
    return hash_password("Dummy-Timing-Equalization-Value!99")


def generate_session_token() -> str:
    """Generate a 256-bit cryptographically random URL-safe session token."""
    return secrets.token_urlsafe(32)


def hash_session_token(raw_token: str) -> str:
    """Hash a raw session token with SHA-256 before database persistence."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_csrf_token(raw_session_token: str, secret_key: str) -> str:
    """Derive an HMAC-SHA256 CSRF token bound to the current session token."""
    return hmac.new(
        secret_key.encode("utf-8"),
        raw_session_token.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_csrf_token(
    header_token: str | None,
    cookie_token: str | None,
    raw_session_token: str | None,
    secret_key: str,
) -> bool:
    """Validate double-submit CSRF cookie + header bound via HMAC to the session."""
    if not header_token or not cookie_token or not raw_session_token:
        return False
    if not hmac.compare_digest(header_token, cookie_token):
        return False
    expected = generate_csrf_token(raw_session_token, secret_key)
    return hmac.compare_digest(header_token, expected)
