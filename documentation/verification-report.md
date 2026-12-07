# Verification Report

> **Scope:** Documents real execution results, dependency verification, live server checks, and repository hygiene checks performed on the **Secure Authentication Lab** (`Cyber Security Internship – Task 2`).

---

## 1. Environment & Dependency Verification

- **Operating System:** Windows (`win32`)
- **Python Version:** `3.13.3`
- **Virtual Environment:** `.venv/` created cleanly and isolated from global packages.
- **Installed Core Dependencies:** `fastapi-0.165.2`, `uvicorn-0.56.0`, `sqlalchemy-2.1.10`, `pydantic-2.14.4`, `email-validator-2.4.0`, `argon2-cffi-25.1.0`, `python-dotenv-1.2.4`, `httpx-0.29.0`, `pytest-9.2.0`.

---

## 2. Live Service & Health Endpoint Verification

The FastAPI service was started locally using Uvicorn and probed at `GET /health`:
- **HTTP Status:** `200`
- **Response Payload:**
  ```json
  {"status":"ok","service":"Secure Authentication Lab","database":"connected"}
  ```
- **Cleanup:** Temporary verification SQLite database was removed after stopping the server.

---

## 3. Automated Security Test Verification

- **Command Executed:** `.\.venv\Scripts\python.exe -m pytest -v`
- **Outcome:** **18 passed, 0 failed** in `9.58s` (1 `StarletteDeprecationWarning` from `fastapi/testclient.py`).
- **Saved Evidence:**
  - Full raw output: [../test-results/pytest-output.txt](../test-results/pytest-output.txt)
  - Coverage matrix: [../test-results/test-summary.md](../test-results/test-summary.md)

All 15 required security scenarios (plus CSRF validation, security headers, health readiness, and log hygiene checks) passed against isolated per-test SQLite databases.

---

## 4. Repository & Secret Hygiene Verification

- `.gitignore` excludes `.env`, `.env.*` (except `.env.example`), `*.db` / `*.sqlite*`, `.venv/`, `__pycache__/`, and `.pytest_cache/`.
- No hardcoded secrets, passwords, API keys, or real user credentials exist in source files, tests, or documentation.
- Local `.venv/` and temporary SQLite artifacts remain untracked by Git.
