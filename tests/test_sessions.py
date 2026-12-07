"""Automated tests for session cookies, expiration, invalidation, and /me access."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.main import create_app
from app.models import UserSession, utc_now
from tests.conftest import VALID_EMAIL, VALID_PASSWORD


def _find_cookie_header(headers, name: str) -> str:
    for header in headers.get_list("set-cookie"):
        if header.startswith(f"{name}="):
            return header
    raise AssertionError(f"Set-Cookie header for {name!r} not found.")


def test_secure_cookie_attributes(client, registered_user, test_settings, db_session_factory):
    """9. Session cookie enforces HttpOnly, SameSite, Path, and Secure in production mode."""
    login_resp = client.post(
        "/login",
        json={"email": VALID_EMAIL, "password": VALID_PASSWORD},
    )
    assert login_resp.status_code == 200
    cookie_header = _find_cookie_header(login_resp.headers, "session_id").lower()
    assert "httponly" in cookie_header
    assert "samesite=lax" in cookie_header
    assert "path=/" in cookie_header
    assert "max-age=" in cookie_header

    # Verify Secure attribute is set when COOKIE_SECURE=true (production configuration)
    prod_settings = test_settings.model_copy(
        update={"environment": "production", "cookie_secure": True}
    )
    app = create_app()
    from app.database import get_db

    def override_db():
        db = db_session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_settings] = lambda: prod_settings

    from fastapi.testclient import TestClient

    with TestClient(app) as prod_client:
        prod_resp = prod_client.post(
            "/login",
            json={"email": VALID_EMAIL, "password": VALID_PASSWORD},
        )
        assert prod_resp.status_code == 200
        prod_cookie = _find_cookie_header(prod_resp.headers, "session_id").lower()
        assert "secure" in prod_cookie
        assert "httponly" in prod_cookie
        assert "samesite=lax" in prod_cookie


def test_successful_authenticated_session(client, registered_user):
    """10. Valid session cookie grants access to GET /me."""
    login_resp = client.post(
        "/login",
        json={"email": VALID_EMAIL, "password": VALID_PASSWORD},
    )
    assert login_resp.status_code == 200

    me_resp = client.get("/me")
    assert me_resp.status_code == 200
    assert me_resp.json()["email"] == VALID_EMAIL


def test_invalid_session_rejected(client):
    """11. Missing or forged session cookies are rejected with 401 Unauthorized."""
    missing_resp = client.get("/me")
    assert missing_resp.status_code == 401

    client.cookies.set("session_id", "forged-invalid-session-token")
    forged_resp = client.get("/me")
    assert forged_resp.status_code == 401


def test_session_expiration_rejected(client, registered_user, db_session: Session):
    """12. Expired server-side sessions are rejected with 401 Unauthorized."""
    login_resp = client.post(
        "/login",
        json={"email": VALID_EMAIL, "password": VALID_PASSWORD},
    )
    assert login_resp.status_code == 200

    db_sess = db_session.execute(select(UserSession)).scalar_one()
    db_sess.expires_at = utc_now() - timedelta(minutes=1)
    db_session.commit()

    me_resp = client.get("/me")
    assert me_resp.status_code == 401


def test_logout_invalidation_revokes_server_session(client, registered_user):
    """13. Logout revokes the server session so replaying the old cookie fails with 401."""
    login_resp = client.post(
        "/login",
        json={"email": VALID_EMAIL, "password": VALID_PASSWORD},
    )
    assert login_resp.status_code == 200
    raw_token = login_resp.cookies.get("session_id")
    csrf_token = login_resp.cookies.get("csrf_token")
    assert raw_token and csrf_token

    logout_resp = client.post(
        "/logout",
        headers={"X-CSRF-Token": csrf_token},
    )
    assert logout_resp.status_code == 200
    assert logout_resp.json()["message"] == "Logged out successfully."

    # Even if an attacker replays the captured session token, server-side revocation blocks it
    client.cookies.set("session_id", raw_token)
    replay_resp = client.get("/me")
    assert replay_resp.status_code == 401
