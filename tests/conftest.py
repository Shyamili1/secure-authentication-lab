"""Shared Pytest fixtures providing an isolated database, settings, and HTTP client."""

from __future__ import annotations

from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings, get_settings
from app.database import Base, get_db
from app.main import create_app
from app.rate_limiter import login_rate_limiter

VALID_EMAIL = "student@example.edu"
VALID_PASSWORD = "StrongPassword!2026"


@pytest.fixture()
def test_settings(tmp_path) -> Settings:
    """Return isolated test settings backed by a per-test SQLite database."""
    db_file = tmp_path / "test_auth.db"
    return Settings(
        app_name="Secure Authentication Lab (Test)",
        environment="test",
        database_url=f"sqlite:///{db_file.as_posix()}",
        session_secret_key="test-secret-key-at-least-32-characters-long-1234",
        session_cookie_name="session_id",
        session_ttl_minutes=30,
        cookie_secure=False,
        cookie_samesite="lax",
        csrf_enabled=True,
        csrf_cookie_name="csrf_token",
        csrf_header_name="X-CSRF-Token",
        login_rate_limit_max_attempts=5,
        login_rate_limit_window_seconds=60,
        allowed_origins=["http://localhost:3000"],
    )


@pytest.fixture()
def db_session_factory(test_settings: Settings):
    """Create a fresh SQLAlchemy schema and sessionmaker for each test."""
    engine = create_engine(
        test_settings.database_url,
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    try:
        yield TestingSessionLocal
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture()
def db_session(db_session_factory) -> Generator[Session, None, None]:
    """Direct database session fixture for verifying hashed records in SQLite."""
    session = db_session_factory()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client(test_settings: Settings, db_session_factory) -> Generator[TestClient, None, None]:
    """FastAPI TestClient (powered by HTTPX) with isolated DB, settings, and clean rate limiter."""
    login_rate_limiter.reset()
    application = create_app()

    def override_get_db() -> Generator[Session, None, None]:
        db = db_session_factory()
        try:
            yield db
        finally:
            db.close()

    application.dependency_overrides[get_db] = override_get_db
    application.dependency_overrides[get_settings] = lambda: test_settings

    with TestClient(application) as test_client:
        yield test_client

    application.dependency_overrides.clear()
    login_rate_limiter.reset()


@pytest.fixture()
def registered_user(client: TestClient) -> dict:
    """Register and return a baseline valid user account."""
    resp = client.post(
        "/register",
        json={"email": VALID_EMAIL, "password": VALID_PASSWORD},
    )
    assert resp.status_code == 201
    return resp.json()
