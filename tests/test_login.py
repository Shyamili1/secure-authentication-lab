"""Automated tests for login verification, generic errors, and hashed session storage."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import UserSession
from app.security import hash_session_token
from tests.conftest import VALID_EMAIL, VALID_PASSWORD


def test_successful_login_and_hashed_session_storage(
    client, registered_user, db_session: Session
):
    """6. Valid credentials log in and persist only the SHA-256 hash of the random token."""
    response = client.post(
        "/login",
        json={"email": VALID_EMAIL, "password": VALID_PASSWORD},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["email"] == VALID_EMAIL
    assert "password_hash" not in body

    raw_token = response.cookies.get("session_id")
    assert raw_token is not None
    assert len(raw_token) >= 32

    stored = db_session.execute(select(UserSession)).scalar_one()
    assert stored.token_hash != raw_token
    assert stored.token_hash == hash_session_token(raw_token)
    assert stored.revoked is False


def test_incorrect_password_rejected(client, registered_user):
    """7. Incorrect password returns 401 Unauthorized and issues no session cookie."""
    response = client.post(
        "/login",
        json={"email": VALID_EMAIL, "password": "WrongPassword!999"},
    )
    assert response.status_code == 401
    assert "session_id" not in response.cookies


def test_generic_authentication_error_prevents_enumeration(client, registered_user):
    """8. Non-existent email and wrong password return identical status and error detail."""
    wrong_pwd_resp = client.post(
        "/login",
        json={"email": VALID_EMAIL, "password": "WrongPassword!999"},
    )
    unknown_email_resp = client.post(
        "/login",
        json={"email": "nonexistent@example.edu", "password": "WrongPassword!999"},
    )

    assert wrong_pwd_resp.status_code == 401
    assert unknown_email_resp.status_code == 401
    assert wrong_pwd_resp.json() == unknown_email_resp.json()
    assert wrong_pwd_resp.json()["detail"] == "Invalid email or password."
