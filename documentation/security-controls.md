# Security Controls Reference

> **Purpose:** Maps each implemented security control in the **Secure Authentication Lab** to its code module, configuration setting, and operational limitations.

---

## 1. Implemented Security Controls Matrix

| Control Area | Implementation | Module / File | Config Variable(s) |
| :--- | :--- | :--- | :--- |
| **Password Hashing** | Argon2id (`time_cost=2`, `memory_cost=19456`, `parallelism=1`) via `argon2-cffi` | `app/security.py`, `app/main.py` | — |
| **Timing Side-Channel Mitigation** | Dummy Argon2id hash verification when email is not found on login | `app/security.py`, `app/main.py` | — |
| **Random Session Tokens** | 256-bit CSPRNG tokens via `secrets.token_urlsafe(32)` | `app/security.py`, `app/sessions.py` | `SESSION_TTL_MINUTES` |
| **Hashed Session Storage** | Only SHA-256 digest (`token_hash`) stored in SQLite `sessions` table | `app/models.py`, `app/sessions.py` | — |
| **Cookie Hardening** | `HttpOnly=True`, configurable `Secure`, `SameSite=Lax`, `Path=/`, `Max-Age` | `app/sessions.py`, `app/config.py` | `COOKIE_SECURE`, `COOKIE_SAMESITE`, `SESSION_COOKIE_NAME` |
| **CSRF Protection** | Double-submit `csrf_token` cookie + `X-CSRF-Token` header verified via HMAC-SHA256 bound to session token | `app/security.py`, `app/main.py` | `CSRF_ENABLED`, `CSRF_COOKIE_NAME`, `CSRF_HEADER_NAME`, `SESSION_SECRET_KEY` |
| **Session Expiration & Logout** | Server-side `expires_at` UTC check + `revoked=True` on `POST /logout` + cookie deletion | `app/sessions.py`, `app/main.py` | `SESSION_TTL_MINUTES` |
| **Login Rate Limiting** | Sliding-window rate limiter on `(client_ip, email)` returning `429` + `Retry-After` | `app/rate_limiter.py`, `app/main.py` | `LOGIN_RATE_LIMIT_MAX_ATTEMPTS`, `LOGIN_RATE_LIMIT_WINDOW_SECONDS` |
| **Generic Auth Errors** | Identical `401` `"Invalid email or password."` for unknown user, bad password, or inactive account | `app/main.py` | — |
| **Server-Side Input Validation** | Strict Pydantic schemas (`extra="forbid"`, `EmailStr`, min/max lengths, password strength rules) | `app/schemas.py` | — |
| **Security Headers & CORS** | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Cache-Control: no-store`, restricted CORS | `app/main.py` | `ALLOWED_ORIGINS` |
| **Safe Logging & Secrets** | Secrets/DB/env excluded via `.gitignore`; logs record only `user_id` and `client_ip`, never passwords or tokens | `app/main.py`, `app/config.py`, `.gitignore` | `ENVIRONMENT`, `SESSION_SECRET_KEY` |

---

## 2. Production vs. Localhost Configuration Notes

1. **HTTPS & `COOKIE_SECURE`:**
   - Localhost testing over `http://127.0.0.1:8000` uses `COOKIE_SECURE=false` because browsers do not transmit `Secure` cookies over plain HTTP (some browsers exempt `localhost`, but HTTP clients like `curl` or test tools require `false` on HTTP).
   - Setting `ENVIRONMENT=production` in `app/config.py` enforces `COOKIE_SECURE=true` and rejects missing or placeholder `SESSION_SECRET_KEY` values.
2. **In-Memory Rate Limiter Limitations:**
   - `SlidingWindowRateLimiter` stores attempt timestamps in process memory (`dict[str, deque[float]]`).
   - It is ideal for a single-process FastAPI lab and deterministic automated testing, **but** counters reset on server restart and are not shared across multiple Uvicorn/Gunicorn worker processes. Production multi-instance deployments should swap the backend to Redis or an API gateway rate limiter.
3. **Client IP Extraction:**
   - `_extract_client_ip` reads `request.client.host` directly rather than trusting raw `X-Forwarded-For` headers (which clients can spoof unless stripped and rewritten by a trusted reverse proxy).
4. **SQLite Concurrency:**
   - SQLite is used for lightweight local reproducibility; high-concurrency production deployments should migrate `DATABASE_URL` to PostgreSQL.
