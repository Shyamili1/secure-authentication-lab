# Automated Test Summary

- **Test Runner:** `pytest 9.2.0` (`Python 3.13.3`, Windows, virtual environment `.venv`)
- **Total Collected:** 18 tests
- **Passed:** 18
- **Failed / Skipped:** 0
- **Duration:** 9.58 seconds (1 third-party `StarletteDeprecationWarning` regarding `httpx` / `httpx2` in FastAPI's `TestClient`)
- **Raw Output Log:** [pytest-output.txt](./pytest-output.txt)

---

## Test Case Coverage Matrix

| # | Requirement Covered | Test File & Function | Result |
| :---: | :--- | :--- | :---: |
| 1 | Successful registration | `tests/test_registration.py::test_successful_registration` | **PASSED** |
| 2 | Duplicate registration rejection | `tests/test_registration.py::test_duplicate_registration_rejected` | **PASSED** |
| 3 | Invalid email rejection | `tests/test_registration.py::test_invalid_email_rejected` | **PASSED** |
| 4 | Weak password rejection | `tests/test_registration.py::test_weak_password_rejected` | **PASSED** |
| 5 | Password hashed with Argon2id (not plaintext) | `tests/test_registration.py::test_password_hashed_with_argon2id_not_plaintext` | **PASSED** |
| 6 | Successful login & hashed session storage | `tests/test_login.py::test_successful_login_and_hashed_session_storage` | **PASSED** |
| 7 | Incorrect password rejection | `tests/test_login.py::test_incorrect_password_rejected` | **PASSED** |
| 8 | Generic authentication errors (anti-enumeration) | `tests/test_login.py::test_generic_authentication_error_prevents_enumeration` | **PASSED** |
| 9 | Secure cookie attributes (`HttpOnly`, `SameSite`, `Secure` in prod) | `tests/test_sessions.py::test_secure_cookie_attributes` | **PASSED** |
| 10 | Successful authenticated session (`GET /me`) | `tests/test_sessions.py::test_successful_authenticated_session` | **PASSED** |
| 11 | Invalid / forged session rejection | `tests/test_sessions.py::test_invalid_session_rejected` | **PASSED** |
| 12 | Session expiration rejection | `tests/test_sessions.py::test_session_expiration_rejected` | **PASSED** |
| 13 | Logout invalidation (server-side revocation) | `tests/test_sessions.py::test_logout_invalidation_revokes_server_session` | **PASSED** |
| 14 | Login rate limiting (`429` + `Retry-After`) | `tests/test_rate_limiting.py::test_login_rate_limiting_returns_429` | **PASSED** |
| 15 | Server-side input validation (empty, oversized, extra fields) | `tests/test_security.py::test_input_validation_rejects_empty_oversized_and_extra_fields` | **PASSED** |
| 16 | CSRF protection on cookie-authenticated `POST /logout` | `tests/test_security.py::test_csrf_protection_enforced_on_logout` | **PASSED** |
| 17 | Health endpoint & security response headers | `tests/test_security.py::test_health_and_security_headers` | **PASSED** |
| 18 | Sensitive data excluded from logs | `tests/test_security.py::test_sensitive_data_not_logged` | **PASSED** |

---

## Live Application Verification

- **Server Command:** `.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8765`
- **Health Check (`GET /health`):** Returned `HTTP 200` with body:
  ```json
  {"status":"ok","service":"Secure Authentication Lab","database":"connected"}
  ```
