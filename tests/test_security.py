"""Automated tests for input validation, CSRF protection, headers, health, and log hygiene."""

from __future__ import annotations

import logging

from tests.conftest import VALID_EMAIL, VALID_PASSWORD


def test_input_validation_rejects_empty_oversized_and_extra_fields(client):
    """15. Server-side validation rejects empty, oversized, and extra unexpected fields."""
    # Empty email and password
    assert client.post("/register", json={"email": "", "password": VALID_PASSWORD}).status_code == 422
    assert client.post("/register", json={"email": VALID_EMAIL, "password": ""}).status_code == 422
    assert client.post("/login", json={"email": VALID_EMAIL, "password": "   "}).status_code == 422

    # Excessively long email (>254) and password (>128)
    long_email = ("a" * 245) + "@example.edu"
    assert (
        client.post("/register", json={"email": long_email, "password": VALID_PASSWORD}).status_code
        == 422
    )
    long_pwd = "A1!" + ("x" * 130)
    assert (
        client.post("/register", json={"email": VALID_EMAIL, "password": long_pwd}).status_code
        == 422
    )

    # Extra mass-assignment style unexpected fields
    extra_resp = client.post(
        "/register",
        json={"email": VALID_EMAIL, "password": VALID_PASSWORD, "is_active": False, "id": 999},
    )
    assert extra_resp.status_code == 422


def test_csrf_protection_enforced_on_logout(client, registered_user):
    """Cookie-authenticated POST /logout rejects missing or forged CSRF tokens with 403."""
    login_resp = client.post(
        "/login",
        json={"email": VALID_EMAIL, "password": VALID_PASSWORD},
    )
    assert login_resp.status_code == 200
    csrf_token = login_resp.cookies.get("csrf_token")
    assert csrf_token

    # Missing CSRF header
    no_csrf = client.post("/logout")
    assert no_csrf.status_code == 403

    # Forged CSRF header
    bad_csrf = client.post("/logout", headers={"X-CSRF-Token": "forged-csrf-token"})
    assert bad_csrf.status_code == 403

    # Valid CSRF header succeeds
    ok_csrf = client.post("/logout", headers={"X-CSRF-Token": csrf_token})
    assert ok_csrf.status_code == 200


def test_health_and_security_headers(client):
    """Health endpoint returns ok/connected and responses carry security headers."""
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["database"] == "connected"
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("cache-control") == "no-store"


def test_sensitive_data_not_logged(client, caplog):
    """Passwords and raw session tokens must never appear in application logs."""
    caplog.set_level(logging.INFO, logger="auth_lab")
    client.post("/register", json={"email": VALID_EMAIL, "password": VALID_PASSWORD})
    login_resp = client.post("/login", json={"email": VALID_EMAIL, "password": VALID_PASSWORD})
    raw_token = login_resp.cookies.get("session_id")

    combined_logs = "\n".join(record.getMessage() for record in caplog.records)
    assert VALID_PASSWORD not in combined_logs
    assert raw_token not in combined_logs
