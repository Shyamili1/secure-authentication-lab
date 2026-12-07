# Secure Authentication Lab

**Cyber Security Internship – Task 2: Secure Authentication Lab**

A complete, locally runnable authentication microservice built with **Python 3**, **FastAPI**, **SQLAlchemy**, **SQLite**, and **Argon2id**, demonstrating secure password storage, server-side session management with `HttpOnly` cookies, CSRF protection, sliding-window login rate limiting, and automated security testing with **Pytest** and **HTTPX**.

---

## 1. Objective

The objective of this lab is to build and verify a secure authentication service from scratch following OWASP Authentication and Session Management best practices—replacing common insecure patterns (plaintext/MD5 passwords, predictable session tokens, verbose account-enumeration errors, and unthrottled login forms) with concrete, testable server-side controls.

---

## 2. Features

- **User Registration (`POST /register`):** Email normalization and format validation, strong password enforcement (12–128 chars, mixed case, digit, special char, common-password rejection), duplicate-account rejection (`409`), and **Argon2id** password hashing.
- **Secure Login (`POST /login`):** Generic error messages (`401`) for unknown emails and wrong passwords, dummy Argon2id verification to equalize response timing, 256-bit CSPRNG session tokens, and SHA-256 hashed session storage in SQLite.
- **Server-Side Session Management (`GET /me`, `POST /logout`):** `HttpOnly` session cookies, environment-controlled `Secure` attribute, `SameSite=Lax`, explicit `expires_at` checks, and server-side revocation on logout.
- **CSRF Protection:** HMAC-SHA256 bound double-submit `csrf_token` cookie + `X-CSRF-Token` header validation on cookie-authenticated state-changing requests (`POST /logout`).
- **Rate Limiting:** Thread-safe sliding-window rate limiter on `POST /login` keyed by client IP and target email, returning `HTTP 429 Too Many Requests` with `Retry-After`.
- **Input Validation & Security Headers:** Strict Pydantic schemas (`extra="forbid"`, length limits, empty/whitespace rejection), safe error handling, and response hardening headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`).

---

## 3. Technology Stack

| Component | Technology |
| :--- | :--- |
| **Language** | Python 3.13 |
| **Web Framework** | FastAPI + Uvicorn |
| **Database & ORM** | SQLite + SQLAlchemy 2.x |
| **Password Hashing** | Argon2id (`argon2-cffi`) |
| **Validation & Config** | Pydantic v2 (`email-validator`), `python-dotenv` |
| **Testing** | Pytest + HTTPX (`FastAPI TestClient`) |

---

## 4. Architecture

```text
Client / Browser / HTTPX
   │  JSON + HttpOnly session_id cookie + X-CSRF-Token header
   ▼
FastAPI Application (app/main.py)
   ├── Security Headers & CORS Middleware
   ├── Pydantic Schemas (app/schemas.py) ──► Strict input validation
   ├── Rate Limiter (app/rate_limiter.py) ─► Sliding-window login throttling
   ├── Security Helpers (app/security.py) ─► Argon2id, CSPRNG, SHA-256, HMAC-CSRF
   └── Session Manager (app/sessions.py) ─► Server-side TTL & revocation
          │
          ▼
SQLite Database (app/database.py, app/models.py)
   ├── users (id, email, password_hash [$argon2id$], is_active, created_at)
   └── sessions (id, user_id, token_hash [SHA-256], expires_at, revoked)
```

---

## 5. Installation & Setup (Windows PowerShell)

### 5.1 Clone & Navigate
```powershell
git clone https://github.com/Shyamili1/secure-authentication-lab.git
Set-Location secure-authentication-lab
```

### 5.2 Virtual Environment Setup
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```
*(If PowerShell script execution is restricted, you can invoke the virtual environment Python directly with `.\.venv\Scripts\python.exe`.)*

### 5.3 Dependency Installation
```powershell
python -m pip install -r requirements.txt
```

### 5.4 Environment Configuration
Copy `.env.example` to `.env` and set a strong `SESSION_SECRET_KEY`:
```powershell
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(32))"
```
- **Localhost Development:** Keep `ENVIRONMENT=development` and `COOKIE_SECURE=false` so cookies work over `http://127.0.0.1:8000`.
- **Production:** Set `ENVIRONMENT=production` and `COOKIE_SECURE=true` over HTTPS with a unique random `SESSION_SECRET_KEY`.

---

## 6. Running the Application Locally

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Verify the health endpoint in another PowerShell window:
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/health"
```
Expected response:
```json
{
  "status": "ok",
  "service": "Secure Authentication Lab",
  "database": "connected"
}
```

Interactive OpenAPI documentation is available at `http://127.0.0.1:8000/docs`.

---

## 7. API Endpoint Documentation

| Method & Path | Auth Required | Purpose | Key Status Codes |
| :--- | :---: | :--- | :--- |
| `GET /health` | No | Service and SQLite database readiness check | `200`, `503` |
| `POST /register` | No | Create user with validated email & Argon2id password hash | `201`, `409`, `422` |
| `POST /login` | No | Authenticate user, enforce rate limit, set `HttpOnly` `session_id` & `csrf_token` cookies | `200`, `401`, `422`, `429` |
| `GET /me` | Yes (`session_id` cookie) | Return current authenticated user's profile | `200`, `401` |
| `POST /logout` | Yes (`session_id` cookie + `X-CSRF-Token`) | Validate CSRF token, revoke server session, clear cookies | `200`, `401`, `403` |

### Example PowerShell Walkthrough
```powershell
# 1. Register
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/register" `
  -ContentType "application/json" `
  -Body '{"email":"student@example.edu","password":"StrongPassword!2026"}'

# 2. Login (stores cookies in $session)
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/login" `
  -ContentType "application/json" `
  -Body '{"email":"student@example.edu","password":"StrongPassword!2026"}' `
  -SessionVariable webSession

# 3. Access protected profile
Invoke-RestMethod -Method Get -Uri "http://127.0.0.1:8000/me" -WebSession $webSession

# 4. Logout with CSRF token
$csrf = ($webSession.Cookies.GetCookies("http://127.0.0.1:8000") | Where-Object Name -eq "csrf_token").Value
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/logout" `
  -WebSession $webSession `
  -Headers @{ "X-CSRF-Token" = $csrf }
```

---

## 8. Running Automated Tests

Execute the full Pytest security test suite:
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

To save test output to `test-results\pytest-output.txt`:
```powershell
.\.venv\Scripts\python.exe -m pytest -v | Out-File -FilePath "test-results\pytest-output.txt" -Encoding utf8
```

---

## 9. Test Results

- **Status:** **18 passed, 0 failed** (`9.58s` on Python `3.13.3` / Pytest `9.2.0`).
- **Artifacts:**
  - Raw Pytest log: [test-results/pytest-output.txt](./test-results/pytest-output.txt)
  - Structured test summary: [test-results/test-summary.md](./test-results/test-summary.md)
  - Full verification report: [documentation/verification-report.md](./documentation/verification-report.md)

---

## 10. Security Controls & Documentation

- [Authentication Security Note](./documentation/authentication-security-note.md) — Plain-English explanation of hashing, Argon2id, random tokens, cookie flags, session expiry, rate limiting, generic errors, and server-side validation.
- [Security Controls Reference](./documentation/security-controls.md) — Control-to-module mapping and production vs. localhost guidance.
- [Verification Report](./documentation/verification-report.md) — Dependency, health check, test execution, and secret-hygiene evidence.

---

## 11. Limitations

1. **In-Memory Rate Limiter:** `SlidingWindowRateLimiter` stores attempt history in process memory; counters reset on restart and are not shared across multiple worker processes. Production multi-worker deployments should use Redis or gateway-level rate limiting.
2. **SQLite Storage:** Ideal for single-node local testing; high-concurrency production services should migrate `DATABASE_URL` to PostgreSQL.
3. **Localhost HTTP Cookie Setting:** `COOKIE_SECURE=false` is used for local HTTP testing and must be set to `true` behind HTTPS in production.

---

## 12. Conclusion

The **Secure Authentication Lab** delivers a working, tested FastAPI authentication service backed by Argon2id hashing, hashed CSPRNG server-side sessions, CSRF protection, sliding-window rate limiting, strict Pydantic validation, and 18 passing automated security tests.
