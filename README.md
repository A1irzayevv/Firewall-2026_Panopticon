# Panopticon: Mobile App Security Scanner

**Scan → Fix → Protect.** Upload an Android APK and get a graded security report in about a minute.
Every finding is mapped to OWASP MASVS, explained in plain language by Claude, and comes with a
Kotlin fix.

> Hackathon track A1: Mobile Application and Endpoint Security

---

## 1. Setup and run

### Quick start with Docker (recommended)

You need **Docker Desktop** (or Docker Engine with Compose v2) and **Git**. Nothing else: Java,
apktool, jadx and Python are all inside the container.

Before you start:
- **Ports 80 and 443 must be free.** Caddy, the HTTPS entry point, listens on both. If another
  program (a local web server, or another copy of Panopticon) already uses them, Caddy won't start.
  See *Troubleshooting* below.
- **Linux only:** create the `data/` folder yourself before running any `docker compose` command
  (step 2 below). The backend runs as an unprivileged user (UID 1000). If Docker creates `data/`
  for you, it is owned by root and the backend can't write scan results or accounts to it. Docker
  Desktop on macOS and Windows is not affected.

A new PC starts with **no accounts and no scans**: `.env` (your settings and admin password) and
`data/` (accounts and scans) are not in git. Do this once per PC:

```bash
# 1. Get the code
git clone https://github.com/A1irzayevv/Firewall-2026_Panopticon.git panopticon
cd panopticon

# 2. Create your settings file
cp .env.example .env
mkdir -p data              # Linux only: see "Before you start" above

# 3. Choose the admin password (this is your login)
docker compose run --rm backend python -m app.users hash
#    The first run builds the backend image, which takes a few minutes. Then it asks for a
#    password twice (at least 10 characters) and prints a line like:
#      PANOPTICON_ADMIN_PASSWORD_HASH='scrypt$16384$8$1$...'
#    In .env, replace the empty PANOPTICON_ADMIN_PASSWORD_HASH= line with that whole line,
#    single quotes included. PANOPTICON_ADMIN_USER=admin is already set.
#    Optional, for the AI explanations, also set in .env:  ANTHROPIC_API_KEY=sk-ant-...

# 4. Download the sample vulnerable apps (InsecureBankv2, DIVA, OVAA, AndroGoat, InjuredAndroid)
./scripts/fetch_samples.sh

# 5. Build and start everything (the backend creates the admin account from .env on startup)
docker compose up --build -d
```

Then trust the HTTPS certificate (step 6, below) and open **https://localhost**.

**6. Trust the local HTTPS certificate (once per PC).** Caddy serves the app over HTTPS with a
certificate from its own local CA, so the browser warns until you trust that CA. After the first
start:

```bash
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt
# macOS:
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain caddy-root.crt
# Debian/Ubuntu:
sudo cp caddy-root.crt /usr/local/share/ca-certificates/caddy-root.crt && sudo update-ca-certificates
```

The CA is kept in the `caddy_data` Docker volume, so this survives restarts. Restart the browser
afterwards. (Firefox uses its own store: import the file under Settings → Certificates.) Each PC
creates its own CA, so do this on every PC.

- The first build takes a few minutes, because it downloads a JDK, apktool and jadx.
- The first scan of an app takes 20–70 s, depending on its size. Scanning the same APK again is instant (cached).
- To stop: `docker compose down`. To start again: `docker compose up -d`. After changing code:
  `docker compose up --build -d`. To follow the backend's log: `docker compose logs -f backend`.
- Scan results and accounts are kept in `./data/`. Delete that folder to start fresh (this also
  deletes every account except the admin, which is recreated from `.env`).

| Service | URL | What it is |
|---|---|---|
| Web app | https://localhost | React UI, served through Caddy (HTTP on port 80 redirects to HTTPS) |
| Backend API | https://localhost/api | FastAPI, routed by Caddy; not exposed on its own port; needs a login |

Only Caddy publishes ports (80 and 443). The backend and frontend are reachable only inside the
Docker network, so all traffic from outside is encrypted.

### Signing in

1. Open **https://localhost**. You see the **Sign in** page.
2. Sign in as `admin` with the password you chose in step 3. The sidebar shows
   "Signed in as admin" and a **Log out** button.
3. A sign-in lasts **1 day** (change it with `PANOPTICON_SESSION_DAYS` in `.env`). After that, or
   after **Log out**, the sign-in page comes back.
4. Each user sees only their own scans.

A session also ends early when that user's password changes or the user is removed. Five wrong
passwords within 15 minutes pause sign-in for that user (see *Troubleshooting*).

**Admin password.** `.env` holds only a hash of the admin password, not the password itself. To
change it (or if you forgot it), run `docker compose run --rm backend python -m app.users hash`
again, replace the `PANOPTICON_ADMIN_PASSWORD_HASH` line in `.env`, and run `docker compose up -d`.
Each PC has its own admin password: choose it in step 3 on every PC. Don't copy the hash
between PCs or commit it to git; anyone who has it can try to guess the password offline.

**Other users.** There is no sign-up page; the admin creates accounts:

```bash
docker compose exec backend python -m app.users add alice      # asks for alice's password
docker compose exec backend python -m app.users list
docker compose exec backend python -m app.users passwd alice   # new password; signs alice out
docker compose exec backend python -m app.users remove alice
```

Alice then signs in on the same page and sees only her own scans. Accounts live in `data/` on each
PC; they are not copied between PCs.

**Without an API key** everything still works except the AI review: the report shows rule-based
findings only. Findings are never blocked on the AI.

### Configuration (`.env`)

| Variable | Required | Purpose |
|---|---|---|
| `PANOPTICON_ADMIN_USER` | **Yes** | The admin's username (default in `.env.example`: `admin`) |
| `PANOPTICON_ADMIN_PASSWORD_HASH` | **Yes**, or the next one | Hash of the admin password, from `python -m app.users hash`. Keep it in single quotes |
| `PANOPTICON_ADMIN_PASSWORD` | No | The plain password instead of the hash, for quick local tests. Set only one of the two |
| `PANOPTICON_SESSION_DAYS` | No | How long a sign-in lasts, in days (default 1) |
| `PANOPTICON_COOKIE_SECURE` | No | Set to `false` only when running without Docker over plain HTTP (see below) |
| `ANTHROPIC_API_KEY` | No | Enables the Claude review (explanations, false-positive triage, Kotlin fixes) |
| `ANTHROPIC_AUTH_TOKEN` / `ANTHROPIC_BASE_URL` | No | Use a compatible gateway instead of the official API |
| `ANTHROPIC_MODEL` | No | Model to use (default `claude-opus-5-5`) |

### Running without Docker (for development)

Use this when you want hot reload. You need:
- Python 3.11+, Node 20+, Java 17+
- [apktool](https://apktool.org) 2.9+ and [jadx](https://github.com/skylot/jadx) 1.5+ on your `PATH` (or set `APKTOOL_BIN` / `JADX_BIN`)
- for PDF export, the Pango libraries (macOS: `brew install pango`; Debian/Ubuntu: `apt install libpango-1.0-0 libpangoft2-1.0-0`)

```bash
# Backend: http://localhost:8000
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
export PANOPTICON_ADMIN_USER=admin PANOPTICON_ADMIN_PASSWORD='choose-a-password'
export PANOPTICON_COOKIE_SECURE=false   # plain HTTP here, so the login cookie can't be Secure
uvicorn --host 127.0.0.1 app.main:app --reload

# Frontend: http://localhost:5173 (in a second terminal)
cd frontend
npm install
npm run dev
```

This mode is plain HTTP and meant for local development only; use Docker (HTTPS) for anything
else. Without apktool/jadx the backend starts, but scans fail. Without Pango, PDF export returns a clear
"not available" error; HTML and JSON export still work.

---

## 2. Using it

1. **Scan**: upload an APK (max 150 MB) or click a sample. The progress page shows
   *Decompiling → Analyzing → Scoring → AI review*.
2. **Read the report**: grade A–F, a MASVS radar chart, and findings grouped by category. Each
   finding has its severity, the code with the line highlighted, an explanation and a Kotlin fix.
   Filter by severity with the chips at the top.
3. **Export**: open the **Export** tab in the left bar and download the report as **PDF**,
   **HTML** (one self-contained file) or **JSON**.
4. **History**: every past scan, newest first.

### API

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/scans` | Upload an APK (`multipart/form-data`, field `file`); returns the scan status |
| `GET` | `/api/scans/{id}` | Status, current step and result; the UI polls this every second |
| `GET` | `/api/scans/{id}/report.pdf` | PDF report |
| `GET` | `/api/scans/{id}/report.html` | HTML report (`?download=1` to save as a file) |
| `GET` | `/api/scans` | Recent scans |
| `GET` | `/api/samples` | Bundled sample APKs |
| `POST` | `/api/samples/{name}/scan` | Scan a sample |
| `GET` | `/api/checks` | Number of checks per MASVS category |
| `GET` | `/api/health` | Health check (no login needed) |
| `POST` | `/api/login` | `{"username": "...", "password": "..."}`; sets the session cookie (HttpOnly, Secure, SameSite=Strict) |
| `POST` | `/api/logout` | Ends the session |
| `GET` | `/api/me` | 200 when logged in, 401 otherwise |

Every route except `/api/health` and `/api/login` needs the session cookie from signing in. A scan
that belongs to another user returns 404.

```bash
curl -c jar -H 'Content-Type: application/json' \
     -d '{"username":"admin","password":"..."}' https://localhost/api/login   # sign in once
curl -b jar -F file=@app.apk https://localhost/api/scans       # start a scan, note the "id"
curl -b jar https://localhost/api/scans/<id>                   # poll until "status": "done"
curl -b jar -o report.pdf https://localhost/api/scans/<id>/report.pdf
```

(If you haven't trusted the certificate yet, add `--cacert caddy-root.crt`.)

### CI integration (scan every build)

Panopticon can run inside a build pipeline: it scans the APK the pipeline just built and fails the
build if the app is not secure enough. This needs no server, no account and no network access
(except for the optional AI review). The APK never leaves the build machine.

```bash
docker build -t panopticon -f backend/Dockerfile .      # once, from this repository
mkdir -p panopticon-out
docker run --rm -v "$PWD/build:/in:ro" -v "$PWD/panopticon-out:/out" panopticon \
  python -m app.cli scan /in/app-release.apk \
    --fail-on high --json /out/panopticon.json --html /out/panopticon.html
```

The APK's folder is mounted read-only (`:ro`) and the reports go to a separate folder, so the
scanner can't change anything else in your project.

It prints a summary (grade, finding counts, the worst findings) and exits with:

| Exit code | Meaning | What the build does |
|---|---|---|
| `0` | Scanned, and the app passed the policy | Continues |
| `1` | Scanned, and the app failed the policy | Fails |
| `2` | Could not scan (file missing, unsafe APK, decompilers couldn't read the app) or a report couldn't be written | Fails |

A scan that couldn't read the app always gives `2`, never a pass: an unreadable app has no
findings, and would otherwise look perfectly secure.

| Option | Meaning |
|---|---|
| `--fail-on critical\|high\|medium\|low\|none` | Fail if any finding has this severity or worse. Default: `high`. `none` never fails on findings |
| `--min-grade A\|B\|C\|D\|F` | Also fail if the grade is worse than this one |
| `--json FILE` | The full result as JSON (same format as the API) |
| `--html FILE` / `--pdf FILE` | The report, to keep as a build artifact |
| `--no-ai` | Skip the AI review even if `ANTHROPIC_API_KEY` is set |

Findings that the AI review marks as false positives with high confidence don't count, as in the
score. To enable the AI review, store `ANTHROPIC_API_KEY` as a secret in your CI system and pass
it to the container (`-e ANTHROPIC_API_KEY`). Without it the scan works the same, rule-based only.

**GitHub Actions.** Add to your app's workflow, after the step that builds the APK:

```yaml
      - name: Build the Panopticon scanner
        run: docker build -t panopticon -f backend/Dockerfile https://github.com/A1irzayevv/Firewall-2026_Panopticon.git#main

      - name: Scan the APK
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}   # optional
        run: |
          mkdir -p panopticon-out
          docker run --rm --user "$(id -u):$(id -g)" -e ANTHROPIC_API_KEY \
            -v "$PWD/app/build/outputs/apk/release:/in:ro" -v "$PWD/panopticon-out:/out" \
            panopticon python -m app.cli scan /in/app-release.apk \
            --fail-on high --json /out/panopticon.json --html /out/panopticon.html

      - name: Keep the reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: panopticon-report
          path: panopticon-out/
```

`--user "$(id -u):$(id -g)"` lets the container write the reports into `panopticon-out`, which
belongs to the CI user. The scanner works under any user id.

**Pin the scanner version.** `#main` builds whatever is on the main branch at that moment. For
repeatable, trusted builds, use a release tag or commit instead, for example
`...Firewall-2026_Panopticon.git#<commit-sha>`.

**GitLab CI.** GitLab usually runs Docker in a separate container (Docker-in-Docker), so the
project folder can't be mounted. Copy the APK in and the reports out instead (this also works on
any other CI system):

```yaml
panopticon:
  stage: test
  image: docker:27
  services: [docker:27-dind]
  variables:
    DOCKER_TLS_CERTDIR: "/certs"
  script:
    - docker build -t panopticon -f backend/Dockerfile https://github.com/A1irzayevv/Firewall-2026_Panopticon.git#main
    - >
      docker create --name scan -e ANTHROPIC_API_KEY panopticon sh -c
      'mkdir -p /tmp/out && python -m app.cli scan /tmp/app.apk --fail-on high
      --json /tmp/out/panopticon.json --html /tmp/out/panopticon.html'
    - docker cp app/build/outputs/apk/release/app-release.apk scan:/tmp/app.apk
    - docker start -a scan || code=$?
    - docker cp scan:/tmp/out/. .
    - exit ${code:-0}
  artifacts:
    when: always
    paths: [panopticon.json, panopticon.html]
```

Change the APK path to where your build puts it. Docker-in-Docker runs a privileged container on
the CI runner; use it only on runners meant for that. Building the scanner image takes a few minutes
the first time; CI systems with a Docker layer cache reuse it afterwards.

#### Checking the CI command yourself (for reviewers)

You can run exactly what a CI machine runs, on your own computer, without GitHub or GitLab. Run
these from the project folder. Each command is **one line**: copy it whole. (If you split a
command over several lines with `\`, a space pasted after a `\` breaks it.)

**1. Build the scanner and prepare the test folders** (needs the samples from
`./scripts/fetch_samples.sh`):

```bash
docker build -t panopticon -f backend/Dockerfile .
```
```bash
mkdir -p ci-test/in ci-test/out && cp samples/DIVA.apk ci-test/in/app-release.apk && echo "hello" > ci-test/in/not-an-apk.apk
```

**2. Run the scan the way CI does,** then look at the exit code:

```bash
docker run --rm --user 4242:4242 -v "$PWD/ci-test/in:/in:ro" -v "$PWD/ci-test/out:/out" panopticon python -m app.cli scan /in/app-release.apk --no-ai --json /out/panopticon.json --html /out/panopticon.html; echo "exit code: $?"
```

Expected: a summary ending in **FAILED the policy** (DIVA has 8 high findings) and
**exit code: 1**, which would fail a CI build. `--user 4242:4242` imitates a CI machine's user,
and `:ro` makes the APK folder read-only. Open the report with `open ci-test/out/panopticon.html`
(macOS) or `xdg-open ci-test/out/panopticon.html` (Linux).

**3. Check every outcome.** Repeat the command from step 2, changing only what follows
`scan`:

| Replace `/in/app-release.apk --no-ai ...` with | What it checks | Expected exit code |
|---|---|---|
| `/in/app-release.apk --no-ai --fail-on critical` | DIVA has no critical findings | **0** (pass) |
| `/in/app-release.apk --no-ai --fail-on none` | Never fail on findings | **0** (pass) |
| `/in/app-release.apk --no-ai --fail-on none --min-grade C` | DIVA's grade is D, below C | **1** (fail) |
| `/in/app-release.apk --no-ai --fail-on none --min-grade D` | D is good enough | **0** (pass) |
| `/in/nope.apk --no-ai` | The file doesn't exist | **2** (could not scan) |
| `/in/not-an-apk.apk --no-ai` | A text file named `.apk` | **2** (refused) |

To check that a scan the decompilers can't read never passes, make jadx unavailable:

```bash
docker run --rm -e JADX_BIN=/nonexistent/jadx -v "$PWD/ci-test/in:/in:ro" panopticon python -m app.cli scan /in/app-release.apk --no-ai; echo "exit code: $?"
```

Expected: *"Could not scan app-release.apk: jadx could not decompile any code"* and
**exit code: 2**, not a pass.

**4. Optional: with the AI review.** Remove `--no-ai` and pass the API key from your `.env`:

```bash
docker run --rm --env-file .env --user 4242:4242 -v "$PWD/ci-test/in:/in:ro" -v "$PWD/ci-test/out:/out" panopticon python -m app.cli scan /in/app-release.apk --html /out/panopticon.html; echo "exit code: $?"
```

**5. Clean up:** `rm -rf ci-test`

---

## 3. How it works

```
APK ──► safety checks ──► apktool + jadx ──► analyzers ──► dedupe ──► MASVS scoring ──► report
        (zip-slip,        (in parallel,      (manifest,                (caps: critical → F,     │
         150 MB limit)     120 s each)        rules, entropy,           high → D)                ▼
                                              resilience)                              Claude review
                                                                                       (async, masked
                                                                                        snippets only)
```

- **Decompile:** `apktool` recovers the manifest, resources, assets and native libraries; `jadx`
  recovers Java source. If one tool fails, the scan continues with the other's output.
- **Analyze:** four analyzers.
  - **Manifest checks** read the manifest's structure: debuggable, backups, exported components,
    deep links, FileProvider paths, permissions, minSdk.
  - **YAML pattern rules** (`backend/app/rules/*.yaml`) cover secrets, crypto, storage, network,
    platform and code. Secret rules also search `assets/` and text extracted from native `.so`
    libraries.
  - **Entropy detection** flags random-looking strings that may be secrets.
  - **Missing-protection checks** report no root detection or no certificate pinning.

  Known library code (AndroidX, Google, Kotlin, OkHttp, Flutter and others) is skipped.
- **Score:** each MASVS category starts at 100 (critical −40, high −20, medium −10, low −3). The
  overall score is their average, capped at F by any critical finding and at D by any high.
- **AI review:** Claude explains each finding, flags likely false positives (which then stop
  counting against the score) and suggests a fix. The report is usable before this finishes.

This is **static analysis**: the app is read, never executed. Flutter and React Native apps get a
"partial scan" warning, because their main logic isn't in Java code.

Architecture diagrams for business readers ([`diagram_business.pdf`](docs/diagrams/diagram_business.pdf))
and engineers ([`technical/diagram_texniki.pdf`](docs/diagrams/technical/diagram_texniki.pdf)) are in
`docs/diagrams/`.

### What it checks

62 checks across the six OWASP MASVS categories, including:

| Category | Examples |
|---|---|
| Storage | Hardcoded secrets (AWS, Google, OpenAI, Stripe, GitHub, Slack and about 14 more services), passwords in SharedPreferences, sensitive logs, external storage, unencrypted SQLite, clipboard |
| Crypto | ECB mode, DES/RC4, MD5/SHA-1, hardcoded keys and IVs, insecure `Random` |
| Network | Trust-all TrustManager, allow-all HostnameVerifier, `http://` URLs, cleartext or user-CA network config |
| Platform | Exported components, intent redirection, deep links, broad FileProvider paths, provider path traversal, implicit broadcasts, mutable PendingIntents, WebView risks |
| Code | SQL injection, shell command injection, dynamic code loading, outdated minSdk |
| Resilience | Debuggable build, no root/tamper detection |

---

## 4. Testing

```bash
cd backend
pytest -q                          # unit tests (every rule has a positive and a negative example)
ruff check . && ruff format .      # lint and format
mypy app                           # types

cd ../frontend
npm run lint && npm run build
```

### Detection benchmark

`backend/benchmark/expected.yaml` lists **81 real vulnerabilities**, confirmed by reading the
decompiled code of five deliberately vulnerable apps. Each app also has "absent" checks that catch
false alarms. Run it inside Docker (it uses the container's apktool and jadx and your local code):

```bash
./scripts/fetch_samples.sh
./scripts/benchmark.sh                 # all apps
./scripts/benchmark.sh --app OVAA      # one app
```

Current result: **81/81 caught, 0 false alarms**. The rules were tuned on these same apps, so
treat this as a regression check rather than a real-world accuracy number.

---

## 5. Project layout

```
backend/
  app/
    api/          FastAPI routes (login, scans, samples, reports)
    decompile/    apktool + jadx runner, APK safety checks (zip slip, zip bombs)
    analyzers/    manifest, entropy, resilience analyzers; ScanContext
    rules/        YAML rules + loader (add a regex check without Python)
    scoring/      MASVS scoring (deterministic, unit-tested)
    ai/           Claude review: batching, masking, validation
    report/       Jinja2 HTML template + WeasyPrint PDF
    pipeline.py   decompile → analyze → score → AI
    cli.py        command-line scan for CI pipelines (no server needed)
    users.py      manage user accounts from the command line
  benchmark/      detection benchmark (expected.yaml + runner)
  tests/
frontend/src/
  pages/          Upload, Progress, Report, History, Export
  components/     FindingCard, RadarChart, Sidebar, ...
  api/            typed API client (mirrors the Pydantic models)
scripts/          fetch_samples.sh, benchmark.sh
docs/            architecture diagrams (PDF) and architecture overview page
samples/          downloaded APKs (gitignored)
```

### Adding a check

1. Add a rule to `backend/app/rules/<area>.yaml` with `id`, `severity`, `masvs`, `pattern`,
   `description`, `recommendation` and `fix_kotlin`. Complex checks go in `backend/app/analyzers/`.
2. Add a positive and a negative example to `backend/tests/test_rules.py`.
3. If one of the sample apps has this bug, add it to `backend/benchmark/expected.yaml`, then run
   `./scripts/benchmark.sh`.

Changing rules automatically invalidates cached results, so you don't need to clear `data/`.

---

## 6. Security of the scanner

How the score and grade are calculated, and how the project meets each security requirement
(with code references), is in [SCORING_AND_COMPLIANCE.md](SCORING_AND_COMPLIANCE.md).

APKs are treated as untrusted input:
- Nothing from an APK is ever executed; it is only decompiled and read.
- Each scan gets its own temporary directory, which is deleted afterwards. Zip entries with `..`
  or absolute paths are rejected.
- Limits: 150 MB upload, 120 s per tool, and caps on the number and size of files read.
- Decompilers run as a non-root user in the container.
- Secrets are masked (`AIza****ld7A`) in the UI, reports, logs and AI prompts. Only short
  snippets around a finding are sent to the AI, never whole files.

Access and transport:
- Every API route except the health check and login needs a signed-in user. With no accounts,
  sign-in is refused (nothing runs open). There is no public sign-up; the admin creates accounts.
- Passwords are hashed with scrypt (salted). Wrong usernames and wrong passwords get the same
  answer in the same time, and 5 failures in 15 minutes (per user and address) pause sign-in.
- The session cookie is a random id (HttpOnly, Secure, SameSite=Strict, 1 day); the database
  stores only its hash. Logging out, or changing a password, ends sessions on the server.
- Scans are stored per user and checked on the server: another user's scan returns 404, and the
  scan cache only reuses your own earlier scans.
- All traffic goes through Caddy over HTTPS (HSTS, `X-Frame-Options: DENY`, `nosniff`). The
  backend and frontend have no published ports.

---

## 7. Troubleshooting

| Problem | Fix |
|---|---|
| Port 80 or 443 already in use | Stop the other process (for example another copy of Panopticon: `docker compose down` in its folder), or change the `ports` of `caddy` in `docker-compose.yml` |
| Linux: backend fails with `Permission denied` on `/srv/data` | `data/` is owned by root. Run `sudo chown -R 1000:1000 data`, then `docker compose up -d` |
| Browser warns "connection is not private" | Trust Caddy's local CA (see *Trust the local HTTPS certificate* above) |
| Sign-in says "No accounts exist yet" | The admin wasn't created: the hash line in `.env` is empty (step 3 skipped) or is missing its single quotes. `docker compose logs backend` says which. Fix `.env`, then `docker compose up -d` |
| Admin password doesn't work | Check `docker compose logs backend` for an error about the admin. "not a valid password hash" usually means the single quotes around the hash are missing. Fix `.env`, then `docker compose up -d` |
| Forgot the admin password | Make a new hash with `docker compose run --rm backend python -m app.users hash`, replace the line in `.env`, then `docker compose up -d` |
| "Too many failed attempts" | Wait 15 minutes, or restart the backend: `docker compose restart backend` |
| Old scans disappeared after adding sign-in | Scans from before accounts existed have no owner, so nobody sees them. Delete `data/` to start fresh |
| Sample buttons are missing | Run `./scripts/fetch_samples.sh`, then reload the page |
| "AI unavailable" in the report | Check `ANTHROPIC_API_KEY` in `.env`, then `docker compose up -d` to restart. The rest of the report still works |
| PDF export says "not available" | Only happens outside Docker: install Pango (see [Running without Docker](#running-without-docker-for-development)) |
| A scan takes longer than a minute | Large apps take longer to decompile. Rescanning the same APK is instant |
| Scan failed: "not a valid APK" or "no AndroidManifest.xml" | The file isn't an Android APK. Check that you uploaded the `.apk`, not an `.aab` bundle |
| Scan failed: "Unsafe zip entry" | The APK contains path-traversal entries (`../`) and was rejected on purpose |

---

## 8. Tools used

### Declaration of AI use

- **Claude Code, Claude Opus 5.5 (Anthropic)** was used to help write and edit project, and documentation, including
  this declaration.
- **Claude through the Anthropic API** provides the application's optional AI review: explaining
  detected findings, identifying likely false positives and suggesting Kotlin fixes. The model is
  configurable through `ANTHROPIC_MODEL` (default: `claude-opus-5-5`). Only short, secret-masked
  snippets around findings are sent for review, not entire APKs or source files.
- Decompilation, rule-based detection and the scoring formula are **deterministic, not AI-generated
  decisions**. AI false-positive assessments can affect which findings count toward the final score.
  Without AI credentials, the scanner still produces rule-based reports. AI explanations and fixes
  should be checked against the source code before being relied on or applied.

### Other tools and technologies

| Tool / technology | Use in the project |
|---|---|
| apktool and jadx | Decode APK resources and manifests, and decompile Android bytecode into Java source |
| Python, FastAPI, Uvicorn and Pydantic | Backend API, request handling and data validation |
| PyYAML | Load the security detection rules |
| Jinja2 and WeasyPrint | Generate HTML and PDF security reports |
| React, TypeScript, Vite and Tailwind CSS | Build and style the web interface |
| Recharts | Render the MASVS radar chart |
| Docker and Docker Compose | Package and run the application services |
| Caddy | Serve as the HTTPS entry point and reverse proxy |
| pytest, HTTPX, Ruff and mypy | Backend testing, linting, formatting and type checking |
| ESLint and the TypeScript compiler | Frontend linting and type checking |
| Git | Source version control |

Security checks and report categories are based on **OWASP MASVS**. Benchmark fixtures use the
intentionally vulnerable apps **InsecureBankv2, DIVA, OVAA, AndroGoat and InjuredAndroid**; these
are third-party test targets, not applications developed as part of this project.
