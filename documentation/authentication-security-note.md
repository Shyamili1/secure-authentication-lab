# Authentication Security Note

> **Purpose:** This note explains the core cryptographic, session-management, and input-validation security principles implemented in the **Secure Authentication Lab**, written in clear, beginner-friendly technical English.

---

## 1. Why Passwords Must Be Hashed

Storing passwords in plaintext (or using reversible encryption) means anyone who reads the database—through SQL injection, a leaked backup, or a compromised server—immediately obtains every user's password. Because many people reuse passwords across services, a single leak can compromise external accounts as well.

**Cryptographic password hashing** applies a one-way mathematical function with a unique random **salt** per user. Even if two users choose the exact same password, their stored hashes look completely different, and the original password cannot be decrypted back from the hash.

---

## 2. Why Argon2id Is Used

Not all hash functions are suitable for passwords:
- Fast general-purpose hashes like **MD5**, **SHA-1**, or **SHA-256** were designed to compute billions of hashes per second on modern GPUs, making brute-force guessing cheap if a database leaks.
- **Argon2id** (winner of the Password Hashing Competition and recommended by OWASP) is **memory-hard** and **time-configurable**. Each hash calculation intentionally requires significant RAM (`19 MiB` in this lab) and CPU iterations, severely slowing down GPU and ASIC cracking while remaining fast enough (~20–40 ms) for normal user logins.
- Argon2id combines **Argon2i** (resistance against side-channel timing/cache attacks) and **Argon2d** (resistance against GPU time-memory trade-off cracking).

---

## 3. Why Session Tokens Must Be Random

After a user logs in, the browser sends a session identifier on future requests instead of re-sending the password. If session IDs were sequential (`1001`, `1002`), timestamps, or predictable hashes of a username, an attacker could guess another user's active session ID and hijack their account.

In this lab:
- Each session token is generated with Python's `secrets.token_urlsafe(32)`, providing **256 bits of cryptographic entropy** from the OS CSPRNG.
- Only the **SHA-256 hash** of the token is saved in SQLite. Even if an attacker obtains read access to the `sessions` table, they cannot reconstruct raw session cookies to impersonate logged-in users.

---

## 4. Why Cookies Need `HttpOnly`, `Secure`, and `SameSite` Settings

- **`HttpOnly`:** Prevents browser JavaScript (`document.cookie`) from reading the session cookie. If a Cross-Site Scripting (XSS) bug ever occurs on the frontend, attackers still cannot directly exfiltrate the session cookie.
- **`Secure`:** Instructs the browser to send the cookie **only over encrypted HTTPS** connections, blocking passive interception on public Wi-Fi.
  - *Localhost Development Note:* Because `http://127.0.0.1` and `http://localhost` run over plain HTTP during local testing, `.env.example` sets `COOKIE_SECURE=false` for local development. In production (`ENVIRONMENT=production`), `COOKIE_SECURE` must be `true` over HTTPS.
- **`SameSite=Lax`:** Stops browsers from attaching the session cookie on most cross-site POST requests, mitigating Cross-Site Request Forgery (CSRF) while keeping normal top-level link navigation working. For state-changing authenticated requests (`POST /logout`), this lab adds an explicit **HMAC-bound CSRF token** (`X-CSRF-Token`) as defense in depth.

---

## 5. Why Sessions Need Expiration

If sessions never expired, a stolen or forgotten session on a shared computer or unlocked device would grant permanent access forever. Enforcing a server-side `expires_at` timestamp ensures that:
- Stolen tokens have a strictly bounded window of usefulness.
- Inactive users must re-authenticate after the configured TTL (`SESSION_TTL_MINUTES`).
- Expiration is checked **on the server** (`get_valid_session`), not just via browser cookie `Max-Age`, because an attacker can ignore browser cookie deletion and replay a captured token directly via `curl`.

---

## 6. Why Login Rate Limiting Matters

Without rate limiting, an attacker can automate thousands of login guesses per second (**brute force**) or replay leaked email/password lists from other breaches (**credential stuffing**). Even with Argon2id, an unthrottled endpoint can both compromise weak accounts and exhaust server CPU.

This lab enforces a sliding-window rate limiter on `POST /login` (tracking both client IP and target email), returning `HTTP 429 Too Many Requests` with a `Retry-After` header once the attempt limit is exceeded.

---

## 7. Why Generic Errors Prevent Account Enumeration

If `POST /login` returned `"No account found for that email"` for unknown users and `"Incorrect password"` for real users, an attacker could probe thousands of emails to build a list of valid registered accounts (**account enumeration**) for phishing or targeted attacks.

Instead, this lab:
- Returns the exact same `401 Unauthorized` message (`"Invalid email or password."`) for unknown emails, wrong passwords, and disabled accounts.
- Performs a dummy Argon2id verification when the email does not exist so response times stay comparable and do not leak account existence via timing side channels.

---

## 8. Why Server-Side Validation Is Important

Frontend (HTML/React) validation improves user experience, but attackers can bypass the browser completely using `curl`, Python `httpx`, or proxy tools. Therefore, **every input rule must be enforced on the server**:
- Email format and maximum length (`254` characters) are validated via Pydantic `EmailStr`.
- Password length (`12–128` characters), complexity, and common weak passwords are enforced on `POST /register`.
- Empty, whitespace-only, oversized, and unexpected extra fields (`extra="forbid"`) are rejected with `422 Unprocessable Entity` before touching business logic or the database.
