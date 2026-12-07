"""Automated tests for user registration and Argon2id password storage."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import User
from tests.conftest import VALID_EMAIL, VALID_PASSWORD


def test_successful_registration(client):
    """1. Valid email and strong password create an account without returning password_hash."""
    response = client.post(
        "/register",
        json={"email": "NewStudent@Example.EDU", "password": VALID_PASSWORD},
    )
    assert response.status_code == 201
    data = response.json()
    assert data["email"] == "newstudent@example.edu"
    assert data["is_active"] is True
    assert "id" in data
    assert "created_at" in data
    assert "password" not in data
    assert "password_hash" not in data


def test_duplicate_registration_rejected(client, registered_user):
    """2. Duplicate accounts (including case variants) are rejected with 409 Conflict."""
    response = client.post(
        "/register",
        json={"email": VALID_EMAIL.upper(), "password": VALID_PASSWORD},
    )
    assert response.status_code == 409
    assert "already exists" in response.json()["detail"].lower()


def test_invalid_email_rejected(client):
    """3. Malformed email addresses are rejected with 422 Unprocessable Entity."""
    for bad_email in ["not-an-email", "missing@domain", "@example.com", "a b@example.com"]:
        response = client.post(
            "/register",
            json={"email": bad_email, "password": VALID_PASSWORD},
        )
        assert response.status_code == 422, f"Expected 422 for {bad_email!r}"


def test_weak_password_rejected(client):
    """4. Weak passwords failing length or character-class checks are rejected."""
    weak_passwords = [
        "Short1!",               # too short (< 12)
        "alllowercasepassword1!", # missing uppercase
        "ALLUPPERCASEPASSWORD1!", # missing lowercase
        "NoDigitsPasswordHere!",  # missing digit
        "NoSpecialCharPassword1", # missing special char
        "Password123!",           # blocked common weak password
    ]
    for pwd in weak_passwords:
        response = client.post(
            "/register",
            json={"email": "weak@example.edu", "password": pwd},
        )
        assert response.status_code == 422, f"Expected 422 for weak password {pwd!r}"


def test_password_hashed_with_argon2id_not_plaintext(client, db_session: Session):
    """5. Passwords are stored exclusively as Argon2id hashes, never plaintext."""
    response = client.post(
        "/register",
        json={"email": VALID_EMAIL, "password": VALID_PASSWORD},
    )
    assert response.status_code == 201

    user = db_session.execute(select(User).where(User.email == VALID_EMAIL)).scalar_one()
    assert user.password_hash != VALID_PASSWORD
    assert VALID_PASSWORD not in user.password_hash
    assert user.password_hash.startswith("$argon2id$")
