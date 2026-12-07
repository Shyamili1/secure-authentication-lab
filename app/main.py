"""FastAPI entrypoint for the Secure Authentication Lab."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import Base, engine, get_db
from app.models import User
from app.rate_limiter import login_rate_limiter
from app.schemas import (
    HealthResponse,
    LoginRequest,
    MessageResponse,
    RegisterRequest,
    UserResponse,
)
from app.security import (
    generate_csrf_token,
    get_dummy_password_hash,
    hash_password,
    verify_csrf_token,
    verify_password,
)
from app.sessions import (
    clear_session_cookies,
    create_session,
    get_valid_session,
    revoke_session,
    set_session_cookies,
)

logger = logging.getLogger("auth_lab")

_GENERIC_AUTH_ERROR = "Invalid email or password."


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize database schema on application startup."""
    Base.metadata.create_all(bind=engine)
    yield


def _extract_client_ip(request: Request) -> str:
    """Return direct client IP (avoid trusting spoofable X-Forwarded-For blindly)."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> User:
    """Authenticate the current request using the HttpOnly server-side session cookie."""
    raw_token = request.cookies.get(settings.session_cookie_name)
    db_session = get_valid_session(db, raw_token)
    if db_session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    user = db.get(User, db_session.user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return user


def create_app() -> FastAPI:
    """Construct and configure the FastAPI application."""
    app_settings = get_settings()

    application = FastAPI(
        title=app_settings.app_name,
        version="1.0.0",
        description="Secure authentication service with Argon2id, HttpOnly sessions, CSRF protection, and rate limiting.",
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=app_settings.allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", app_settings.csrf_header_name],
    )

    @application.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return response

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(_: Request, exc: Exception):
        logger.error("Unhandled internal server error: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An unexpected internal error occurred."},
        )

    @application.get("/health", response_model=HealthResponse, tags=["Health"])
    def health_check(
        db: Session = Depends(get_db),
        settings: Settings = Depends(get_settings),
    ) -> HealthResponse:
        """Check service and database readiness."""
        try:
            db.execute(text("SELECT 1"))
            db_status = "connected"
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database connectivity check failed.",
            )
        return HealthResponse(
            status="ok",
            service=settings.app_name,
            database=db_status,
        )

    @application.post(
        "/register",
        response_model=UserResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["Authentication"],
    )
    def register(
        payload: RegisterRequest,
        db: Session = Depends(get_db),
    ) -> UserResponse:
        """Register a new user account with Argon2id password hashing."""
        existing = db.execute(
            select(User).where(User.email == payload.email)
        ).scalar_one_or_none()
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists.",
            )

        user = User(
            email=payload.email,
            password_hash=hash_password(payload.password),
            is_active=True,
        )
        db.add(user)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists.",
            )
        db.refresh(user)
        logger.info("Registered new user account id=%s", user.id)
        return UserResponse.model_validate(user)

    @application.post(
        "/login",
        response_model=UserResponse,
        status_code=status.HTTP_200_OK,
        tags=["Authentication"],
    )
    def login(
        payload: LoginRequest,
        request: Request,
        response: Response,
        db: Session = Depends(get_db),
        settings: Settings = Depends(get_settings),
    ) -> UserResponse:
        """Authenticate a user and issue an HttpOnly server-side session cookie."""
        client_ip = _extract_client_ip(request)
        rate_keys = [f"ip:{client_ip}", f"acct:{payload.email}"]
        allowed, retry_after = login_rate_limiter.check_and_record(
            keys=rate_keys,
            max_attempts=settings.login_rate_limit_max_attempts,
            window_seconds=settings.login_rate_limit_window_seconds,
        )
        if not allowed:
            logger.warning("Login rate limit exceeded for client_ip=%s", client_ip)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many login attempts. Please try again later.",
                headers={"Retry-After": str(retry_after)},
            )

        user = db.execute(
            select(User).where(User.email == payload.email)
        ).scalar_one_or_none()

        if user is None:
            verify_password(payload.password, get_dummy_password_hash())
            logger.info("Failed login attempt (invalid credentials) from client_ip=%s", client_ip)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=_GENERIC_AUTH_ERROR,
            )

        if not verify_password(payload.password, user.password_hash) or not user.is_active:
            logger.info(
                "Failed login attempt (invalid credentials) for user_id=%s from client_ip=%s",
                user.id,
                client_ip,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=_GENERIC_AUTH_ERROR,
            )

        raw_token, _ = create_session(db=db, user_id=user.id, settings=settings)
        csrf_token = generate_csrf_token(raw_token, settings.session_secret_key)
        set_session_cookies(
            response=response,
            raw_token=raw_token,
            csrf_token=csrf_token,
            settings=settings,
        )
        logger.info("Successful login for user_id=%s from client_ip=%s", user.id, client_ip)
        return UserResponse.model_validate(user)

    @application.post(
        "/logout",
        response_model=MessageResponse,
        status_code=status.HTTP_200_OK,
        tags=["Authentication"],
    )
    def logout(
        request: Request,
        response: Response,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
        settings: Settings = Depends(get_settings),
    ) -> MessageResponse:
        """Validate CSRF token, revoke the active server-side session, and clear cookies."""
        raw_token = request.cookies.get(settings.session_cookie_name)
        if settings.csrf_enabled:
            header_token = request.headers.get(settings.csrf_header_name)
            cookie_token = request.cookies.get(settings.csrf_cookie_name)
            if not verify_csrf_token(
                header_token=header_token,
                cookie_token=cookie_token,
                raw_session_token=raw_token,
                secret_key=settings.session_secret_key,
            ):
                logger.warning("CSRF validation failed on logout for user_id=%s", current_user.id)
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="CSRF validation failed.",
                )

        revoke_session(db=db, raw_token=raw_token)
        clear_session_cookies(response=response, settings=settings)
        logger.info("Logged out user_id=%s", current_user.id)
        return MessageResponse(message="Logged out successfully.")

    @application.get("/me", response_model=UserResponse, tags=["Users"])
    def read_current_user(
        current_user: User = Depends(get_current_user),
    ) -> UserResponse:
        """Return the authenticated user's profile."""
        return UserResponse.model_validate(current_user)

    return application


app = create_app()
