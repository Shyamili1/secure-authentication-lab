"""Automated tests for login rate limiting."""

from __future__ import annotations

from tests.conftest import VALID_EMAIL, VALID_PASSWORD


def test_login_rate_limiting_returns_429(client, registered_user, test_settings):
    """14. Exceeding login attempt threshold returns HTTP 429 with Retry-After header."""
    limit = test_settings.login_rate_limit_max_attempts
    for attempt in range(limit):
        resp = client.post(
            "/login",
            json={"email": VALID_EMAIL, "password": "WrongPassword!999"},
        )
        assert resp.status_code == 401, f"Attempt {attempt + 1} should be 401 before limit"

    blocked_resp = client.post(
        "/login",
        json={"email": VALID_EMAIL, "password": VALID_PASSWORD},
    )
    assert blocked_resp.status_code == 429
    assert "Retry-After" in blocked_resp.headers
    assert int(blocked_resp.headers["Retry-After"]) >= 1
    assert "too many login attempts" in blocked_resp.json()["detail"].lower()
