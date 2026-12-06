# Panopticon: scoring and security compliance

This document has two parts:

1. [How the score and grade are calculated](#1-how-the-score-and-grade-are-calculated)
2. [How Panopticon meets the security requirements](#2-how-panopticon-meets-the-security-requirements)

All file references are relative to the repository root. Every number in part 1 was produced by
the real scoring code (`backend/app/scoring/masvs.py`), not calculated by hand.

---

## 1. How the score and grade are calculated

Every scan ends with a score from 0 to 100 and a letter grade from A to F. The calculation is
deterministic: the same findings always give the same score. All of it lives in one file,
`backend/app/scoring/masvs.py`.

### Step 1: Remove duplicates

The same issue reported twice (same rule, same file, same line) counts once
(`dedupe_and_sort`).

### Step 2: Score each OWASP MASVS category

Findings are grouped into the six [OWASP MASVS](https://mas.owasp.org/MASVS/) categories. Each
category starts at **100**, and every finding subtracts points based on its severity:

| Severity | Points subtracted |
|---|---|
| Critical | 40 |
| High | 20 |
| Medium | 10 |
| Low | 3 |
| Info | 0 |

A category never goes below **0**, however many findings it has.

The six categories are:

| Category | What it covers |
|---|---|
| MASVS-STORAGE | Where the app keeps data: hardcoded secrets, passwords in preferences, logs, external storage |
| MASVS-CRYPTO | Encryption: weak algorithms, hardcoded keys, insecure random numbers |
| MASVS-NETWORK | Connections: plain HTTP, disabled certificate checks |
| MASVS-PLATFORM | Android components: exported activities, WebViews, intents |
| MASVS-CODE | Code quality: SQL injection, dynamic code loading, old minimum SDK |
| MASVS-RESILIENCE | Hardening: debuggable builds, no root or tamper detection |

### Step 3: Average the categories

The overall score is the average of the six category scores, rounded to a whole number.

### Step 4: Apply the severity cap

One serious problem must not be hidden by five clean categories, so serious findings cap the
overall score:

| If the app has… | The overall score is at most | So the grade is at most |
|---|---|---|
| Any critical finding | 39 | F |
| Any high finding (and no critical) | 59 | D |

When a cap applies, the report says why, for example *"Capped at D: 1 high-severity finding"*.

### Step 5: Convert the score to a grade

| Score | Grade |
|---|---|
| 90–100 | A |
| 75–89 | B |
| 60–74 | C |
| 40–59 | D |
| 0–39 | F |


### Worked examples

| Findings | Category scores (others are 100) | Average | Cap | Final |
|---|---|---|---|---|
| 2 medium (Network), 1 low (Code) | Network 80, Code 97 | 96.17 | none | **96, A** |
| Same, plus 1 high (Storage) | Storage 80, Network 80, Code 97 | 92.83 | high → 59 | **59, D** |
| 1 critical (Crypto) | Crypto 60 | 93.33 | critical → 39 | **39, F** |
| 3 critical (Storage) | Storage 0 (floor; −120 would be negative) | 83.33 | critical → 39 | **39, F** |
| 1 critical, AI says false positive with **high** confidence | all 100 | 100 | none | **100, A** |
| 1 critical, AI says false positive with **medium** confidence | Crypto 60 | 93.33 | critical → 39 | **39, F** |

The second row shows why the cap exists: without it, an app with a high-severity problem would
get an A (93).

---

## 2. How Panopticon meets the security requirements

| # | Requirement | Status |
|---|---|---|
| 1 | No keys or tokens are hardcoded in the code | ✅ Met |
| 2 | Authentication is enforced on all non-public endpoints | ✅ Met |
| 3 | Authorization checks are performed on the server side | ✅ Met |
| 4 | Input is validated and database queries are parameterized | ✅ Met |
| 5 | No sensitive data is stored in logs | ✅ Met |
| 6 | Data is transmitted over an encrypted channel | ✅ Met (see notes) |
| 7 | Declared dependencies have no known critical vulnerabilities | ✅ Met at the time of writing (see notes) |
| 8 | A threat model document has been submitted | ✅ Met: [THREAT_MODEL.md](THREAT_MODEL.md) |

### 1. No keys or tokens are hardcoded in the code

- **Every secret comes from the environment**, never from the code:
  - the Anthropic API key or token (`backend/app/ai/triage.py:172`)
  - the admin password hash (`backend/app/core/config.py:29`)
- **The environment comes from `.env`**, which is listed in `.gitignore` and never committed.
  `.env.example`, which is committed, has empty values only.
- **The admin password isn't stored in `.env` either**, only its scrypt hash
  (`PANOPTICON_ADMIN_PASSWORD_HASH`). Each PC chooses its own password; the hash is never shared
  or committed.
- **Verified:** a search of every tracked file (excluding tests and detection rules) for API-key
  formats (Anthropic, AWS, Google, GitHub, Slack), private keys and `password = "..."` found
  nothing. The git history contains only placeholders such as `sk-ant-...`.
- **Test files** contain fake keys, needed to test the secret detection rules. They are built by
  string concatenation (for example `"sk-ant-" + "api03-" + "A" * 90`), so they are obviously not
  real and don't trigger secret scanners.

### 2. Authentication is enforced on all non-public endpoints

- **Only two endpoints are public:**
  - `GET /api/health`, used by Docker and monitoring (`backend/app/main.py:38`)
  - `POST /api/login`, which has to be public so that users can sign in
- **Every other route requires login.** The scan router declares the login check once, for all
  its routes (`backend/app/api/scans.py:23`):
  ```python
  router = APIRouter(prefix="/api", dependencies=[Depends(current_user)])
  ```
  A route added to this router later is protected automatically, so a forgotten check can't leave
  it open.
- **How login works** (`backend/app/core/auth.py`, `backend/app/api/auth.py`):
  - Passwords are hashed with scrypt, which is salted and memory-hard
    (`backend/app/core/passwords.py:18`).
  - After login, the browser receives only a random session ID, in a cookie marked `HttpOnly`
    (JavaScript can't read it), `Secure` (HTTPS only) and `SameSite=Strict` (other sites can't use
    it, which blocks CSRF).
  - The database stores only a SHA-256 hash of each session ID (`backend/app/db.py:49`), so a
    leaked database can't be used to sign in.
  - Sessions expire after 1 day (`PANOPTICON_SESSION_DAYS`). Logging out, changing a password or
    removing a user ends sessions **on the server**, not just in the browser.
  - Password guessing is slowed: 5 failures within 15 minutes, for one user from one address,
    pause sign-in (`backend/app/core/auth.py:37`).
  - A wrong username and a wrong password get the same answer in the same time, so usernames
    can't be discovered.
  - There is no public sign-up. The admin account comes from `.env`, and the admin creates other
    accounts from the command line.
  - With no accounts configured, sign-in is refused, so the app never runs open.
- **Tested:** `test_protected_routes_need_login` (`backend/tests/test_auth.py:33`) calls all 9
  protected routes without a session and with a made-up session ID. Each must return 401.

### 3. Authorization checks are performed on the server side

- **Every scan belongs to the user who started it** (an `owner` column in the database).
- **Every database read filters by the logged-in user,** which the server takes from the session
  and never from the request:
  - one scan and its reports: `WHERE id = ? AND owner = ?` (`backend/app/db.py:194`)
  - the scan list (`backend/app/db.py:216`)
  - the scan cache (`backend/app/db.py:204`)
- **Another user's scan returns 404, not 403,** so scan IDs can't be probed to find out which ones
  exist.
- **The scan cache is per user.** Scanning the same APK twice is instant, but only for your own
  earlier scan. Another user uploading the same APK gets a new scan, never yours.
- **Scans from before accounts existed** have no owner, so nobody can see them (safe by default).
- **The browser decides nothing.** The frontend only displays what the server returns.
- **Tested:**
  - `test_other_users_scans_are_invisible` (`backend/tests/test_auth.py:93`)
  - `test_same_apk_from_another_user_is_not_served_from_their_cache`
    (`backend/tests/test_api.py:43`). This test was confirmed to fail when the per-user cache
    filter is removed.

### 4. Input is validated and database queries are parameterized

**Database queries:** every SQL query uses `?` placeholders, with values passed separately, so no
user input is ever placed inside SQL text. The only query built from strings
(`backend/app/db.py:188`) inserts **column names from a fixed list in the code**, never user
input. The values in that query use placeholders too.

**Input validation:**

| Input | How it is validated |
|---|---|
| Login request | Pydantic model (`LoginRequest`, `backend/app/api/auth.py:17`): both fields must be strings |
| Usernames | Lowercased; 2–32 characters from `a–z 0–9 . _ -` (`backend/app/db.py:42`) |
| New passwords | At least 10 characters |
| Uploaded file: size | At most 150 MB, checked while reading, before the file is kept (`backend/app/api/scans.py:64`) |
| Uploaded file: type | Must start with the ZIP signature `PK\x03\x04`, or it is refused at once with "Not an APK file" (`backend/app/api/scans.py:27`) |
| Uploaded file: name | Only the base name is kept (`Path(...).name`), so a name like `../../x` can't choose where the file goes. It is stored under its SHA-256 hash |
| APK contents | Before anything is unpacked (`check_apk_safe`, `backend/app/decompile/runner.py:28`): rejects non-ZIP files, files without `AndroidManifest.xml`, path traversal (`../`, absolute paths, drive letters), symlinks, more than 50,000 entries, more than 1 GB unpacked, and any file over 1 MB compressed more than 100:1 (zip bombs) |
| Sample name | Must be one of the files actually in `samples/` (`backend/app/api/scans.py:147`) |
| `limit` parameter | Forced into the range 1–100 (`backend/app/api/scans.py:82`) |
| Admin password hash in `.env` | Must have the correct scrypt format, or startup refuses it with a clear error |
| AI responses | Validated against a Pydantic schema; unknown IDs and malformed items are dropped |
| Text inside APKs sent to the AI | Treated as untrusted. The system prompt says instructions in it must never be followed, and findings whose code addresses an AI reviewer have the AI's verdict discarded (prompt-injection protection) |

### 5. No sensitive data is stored in logs

The application logs only scan IDs, finding counts, grades, tool names, usernames of accounts
being created, and error types. It never logs:

- **passwords, password hashes or session IDs.** Login attempts are not logged, and request
  bodies are never logged.
- **API keys.** They are read from the environment and passed only to the Anthropic client.
- **secrets found in scanned apps.** They are masked everywhere: in the UI, the reports, the logs
  and the AI prompts (for example `AIza****ld7A`, `backend/app/analyzers/base.py:196`,
  `backend/app/ai/triage.py:69`).
- **uploaded files or their contents.**

The web server's access log records the client's IP address, method, path and status code, for
example `172.23.0.4 - "GET /api/scans/abc123 HTTP/1.1" 200`. Inside Docker the address is
always Caddy's, not the visitor's. Passwords travel in the request body and the session in a
cookie, and neither is logged.

Two log lines include outside text, and both were reviewed:
- AI request errors are logged with their first 200 characters (`backend/app/ai/triage.py:272`).
  Anthropic's error messages don't contain the API key.
- Decompiler errors are logged with the last 500 characters of the tool's output
  (`backend/app/decompile/runner.py:74`). This is tool output about the APK, not user data.

### 6. Data is transmitted over an encrypted channel

- **All traffic goes through Caddy over HTTPS (TLS 1.3).** Caddy is the only service with
  published ports, 80 and 443 (`docker-compose.yml:31`).
- **Plain HTTP on port 80 only redirects to HTTPS** (code 308).
- **The backend and frontend have no published ports** (`docker-compose.yml:7`, `:23`). They can
  only be reached inside the Docker network, through Caddy, so they can't be reached over plain
  HTTP from outside.
- **HSTS** (`Strict-Transport-Security: max-age=31536000`, `Caddyfile:17`) tells browsers to
  always use HTTPS. Caddy also sends `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`.
- **The session cookie is `Secure`,** so the browser never sends it over plain HTTP.
- **Calls to the Anthropic API use HTTPS** (`https://api.anthropic.com`,
  `backend/app/ai/triage.py:183`).
- **Verified:** with the certificate checked against Caddy's CA (not skipped), the connection uses
  TLS 1.3, HTTP redirects to HTTPS, and the old ports 8000 and 5173 are closed.

**Notes:**
- Locally, Caddy uses its own certificate authority (`tls internal`, `Caddyfile:9`), which each
  PC trusts once (see the README). Traffic is fully encrypted either way. For a public server,
  give Caddy a real domain name and it gets a publicly trusted certificate automatically.
- The "Running without Docker" mode in the README is plain HTTP on `127.0.0.1` (this computer
  only), for development. It requires explicitly turning off the `Secure` cookie flag
  (`PANOPTICON_COOKIE_SECURE=false`). It is not meant for real use.

### 7. Declared dependencies have no known critical vulnerabilities

- **Backend:** `pip-audit` reports **no known vulnerabilities** for the dependencies declared in
  `backend/pyproject.toml`.
- **Frontend:** `npm audit` reports **0 vulnerabilities** for the dependencies in
  `frontend/package.json`, development tools included.
- **What was fixed to get there:** `npm audit` first reported 10 vulnerabilities (2 high),
  all in development tools. They mattered, because Docker serves the frontend with the Vite dev
  server, and several of them let a visitor read files from that server. Upgrading the
  dependencies fixed all 10:

  | Package | Old | New |
  |---|---|---|
  | vite | 5.4.2 | 6.4.6 |
  | @vitejs/plugin-react | 4.3.1 | 4.7.0 |
  | postcss | 8.4.41 | 8.5.34 |
  | typescript-eslint | 8.1.0 | 8.74.0 |

- **To re-check at any time:**
  ```bash
  cd backend && pip-audit .
  cd frontend && npm audit
  ```

**Notes:**
- New vulnerabilities are published all the time, so this is true **on the date checked**. Run
  the commands above before every release.
- The backend's dependencies are declared as minimum versions (`>=`), so `pip-audit` checks the
  newest versions a fresh install would get.
- These tools check the declared Python and npm packages only. They don't check the operating
  system packages inside the Docker base images (`python:3.11-slim`, `node:22-alpine`,
  `caddy:2-alpine`), or the apktool and jadx downloads, which are pinned to fixed versions in
  `backend/Dockerfile` (apktool 2.9.3, newer than the 2.9.2 fix for CVE-2024-21633; jadx 1.5.0).
  A container scanner such as Trivy would cover the images.

### 8. A threat model document has been submitted

✅ **Met:** [THREAT_MODEL.md](THREAT_MODEL.md). It covers:

- **Scope:** what the scanner protects and what it doesn't claim (for example runtime testing,
  iOS, app-store monitoring), plus the competition's operating constraints.
- **System overview and data flows:** the web app, the scan pipeline, the optional AI review and
  the CI command.
- **Assets, actors and trust boundaries:** including the APK author as an attacker, the AI
  provider and the CI pipeline.
- **13 threats (T1–T13), classified with STRIDE and prioritized,** each with its existing
  controls, the remaining risk and recommended treatment. Examples: decompiler exploits from
  crafted APKs, data sent to the AI, prompt injection, denial of service, misleading clean scores,
  supply-chain risks, and CI use.
- **Security controls and limitations by component, a recommended action plan, and validation
  status:** what was verified by running it and what is an assumption.
