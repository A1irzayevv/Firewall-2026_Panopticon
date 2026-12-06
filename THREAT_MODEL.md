# Panopticon threat model

**Audience:** the project team, competition reviewers, and operators of the scanner.  
**Assessment:** static review of the repository snapshot; not a penetration test or certification.  
**System:** Panopticon 0.1.0, an Android APK static-analysis application.  
**Deployment assumed:** the local Docker Compose deployment, unless explicitly identified as development or a future deployment. Actual organizer instructions, permitted services, and the specific task description or opening-briefing restrictions must also be checked; this document cannot grant authorization.

## 1. Purpose, scope, and competition constraints

Panopticon accepts an APK, decompiles it without intentionally executing the app, identifies potential Android security issues, scores findings against selected OWASP MASVS categories, and produces reports. Optional AI review enriches findings and can change the score. This model primarily addresses threats **to the scanner and its users**, including the safety of APK processing, rather than asserting that a scanned APK is secure.

### Competition and operating constraints

- Perform security testing and automated analysis only against the team's own solution in its working environment, without affecting the competition network. Do not scan or interfere with external systems, competition infrastructure, or other teams. If authorization is uncertain, stop and seek clarification through the team lead.
- Access to organizer-provided systems, services, APIs and containers is time-limited. Use a test environment and synthetic data for demonstrations.
- Use external AI services only when permitted. Do not send passwords, tokens, keys, other access credentials, personal data, or task material marked confidential. Treat personal and corporate task data as real even when synthetic. Declare AI tools and versions as required.
- If a vulnerability is found outside the team's own solution, stop, do not exploit it or retain or disseminate obtained information, and promptly notify the organizers through the team lead.
- Follow applicable confidentiality, repository, licensing and component-disclosure requirements. A threat model is part of the submission and security assessment.

These constraints do **not** mean a particular APK, network request, public sample, external AI endpoint, or test is automatically authorized. In particular, ordinary owner permission outside the competition does not override its stricter limits. No external targets should be scanned as part of this competition.

### Mobile-app threats the scanner looks for

Mobile-app security threats include embedded keys, insecure local storage, weak certificate validation and distribution of modified apps. In a scanned APK, these can expose credentials or stored data, weaken transport protection, or undermine app integrity. Panopticon's implemented checks include secrets and storage patterns, trust-all/cleartext networking patterns, manifest/component misconfiguration, debuggable builds, and some missing-protection indicators ([backend/app/rules/](backend/app/rules/), [backend/app/analyzers/](backend/app/analyzers/)). These are indicators in the submitted artifact, not proof of exploitability or complete coverage. In particular, detecting every modified APK or monitoring app stores is not an implemented guarantee; runtime behavior and app distribution are outside this scanner's static-analysis scope.

### In scope

- Browser UI and API, sessions, scan ownership, local persistence, reports and exports.
- Hostile or malformed APKs, decompilers, analyzers, AI prompts/responses, and build/runtime dependencies.
- Confidentiality, integrity, availability and safe interpretation of findings.
- The provided Compose/Caddy setup and the optional AI integration.
- The command-line scanner for CI pipelines (`python -m app.cli scan`), run from the backend Docker image on a build machine ([backend/app/cli.py](backend/app/cli.py)).

### Out of scope / not claimed

- Runtime or dynamic testing of APKs, iOS/IPA scanning, app-store monitoring, malware execution, exploitation of findings, or testing external systems. A report is not a MASVS certification.
- Security of users' devices, the container host, AI vendor, package registries and downloaded tools beyond their interfaces with Panopticon. Their compromise remains a dependency risk.
- Proving legal compliance or that the opening briefing or later organizer instructions impose no additional restrictions.

## 2. System overview and data flows

```text
Operator + browser
   | HTTPS + session cookie; APK upload / status / reports
   v
Caddy :443 (HTTP :80 redirects) ----> Vite/React frontend
   | /api/*                              |
   +------------------------------------> FastAPI
                                           | auth + owner-scoped requests
                                           v
                                   SQLite: users, sessions,
                                   scan metadata and results
                                           ^
APK / authorized sample -> upload storage -> safety checks
                                           -> apktool + jadx
                                           -> manifest / YAML rules /
                                              entropy / resilience
                                           -> dedupe + MASVS score
                                           -> HTML, PDF or JSON report

CI build machine -> docker run panopticon python -m app.cli scan <APK>
                    (same safety checks, decompilers, analyzers and scoring;
                     no server, database or login)
                    -> summary + exit code (0 pass, 1 policy failed, 2 not scanned)
                    -> JSON / HTML / PDF report files as build artifacts
                    -> optional external AI review, if a key is passed in
                                           -> optional external AI review
                                              (finding data and app metadata)
                                              -> validated enrichment + rescore
```

1. **Entry and identity.** Caddy publishes ports 80 and 443 and proxies the UI and API. The backend and frontend are exposed inside the Compose network, not published directly ([docker-compose.yml:1-35](docker-compose.yml#L1-L35), [Caddyfile:8-31](Caddyfile#L8-L31)). Browser requests use same-origin session cookies ([frontend/src/api/client.ts:12-17](frontend/src/api/client.ts#L12-L17)). Accounts are created administratively, not by public signup. Session IDs are random, stored hashed server-side, and checked for expiry; password changes revoke sessions ([backend/app/db.py:102-110](backend/app/db.py#L102-L110), [backend/app/db.py:127-152](backend/app/db.py#L127-L152)).
2. **Ingest.** An authenticated user uploads an APK or selects a listed local sample. Uploads are streamed in chunks, checked for ZIP magic and a 150 MiB cap, hashed, and saved by digest under the data directory. The API creates a background scan or reuses a completed scan for the same owner, APK hash and scanner version ([backend/app/api/scans.py:35-77](backend/app/api/scans.py#L35-L77), [backend/app/api/scans.py:138-151](backend/app/api/scans.py#L138-L151)).
3. **Processing.** ZIP metadata checks precede parallel apktool and jadx invocations. Analyzers inspect decompiled output, then findings are deduplicated and scored; failed analyzers and partially failed decompilers produce warnings and partial results. If apktool decodes no manifest or jadx produces no source code, the scan fails instead of being scored ([backend/app/decompile/runner.py](backend/app/decompile/runner.py), `require_usable_output`). A scan-specific work directory is removed in a `finally` block on normal process execution ([backend/app/decompile/runner.py:28-96](backend/app/decompile/runner.py#L28-L96), [backend/app/pipeline.py:41-75](backend/app/pipeline.py#L41-L75), [backend/app/pipeline.py:97-118](backend/app/pipeline.py#L97-L118)).
4. **Storage and delivery.** SQLite persists scan results, account password hashes and hashed sessions; reads and cached results are filtered by owner ([backend/app/db.py:14-40](backend/app/db.py#L14-L40), [backend/app/db.py:190-222](backend/app/db.py#L190-L222)). Authenticated users can retrieve results and HTML/PDF reports. JSON is available through the result API/client export. Jinja autoescapes report content ([backend/app/api/scans.py:96-135](backend/app/api/scans.py#L96-L135), [backend/app/report/render.py:125-160](backend/app/report/render.py#L125-L160)).
5. **CI pipelines.** The same scan runs from the command line on a build machine ([backend/app/cli.py](backend/app/cli.py)). It applies a pass/fail policy (`--fail-on`, `--min-grade`) and exits `0` (pass), `1` (policy failed) or `2` (could not scan, or a report could not be written). There is no server, database or login; the AI review runs only if an API key is passed to the container.
6. **Optional external review.** If AI credentials are configured, the app publishes a usable rule-based result first, then sends batches containing finding snippets/evidence and app metadata to an external service and applies valid replies; high-confidence AI false positives are excluded from score deductions ([backend/app/pipeline.py:78-94](backend/app/pipeline.py#L78-L94), [backend/app/pipeline.py:104-110](backend/app/pipeline.py#L104-L110), [backend/app/ai/triage.py:139-160](backend/app/ai/triage.py#L139-L160), [backend/app/scoring/masvs.py:25-26](backend/app/scoring/masvs.py#L25-L26)).

## 3. Assets, actors and trust boundaries

### Assets and security objectives

| Asset | Objective |
|---|---|
| Uploaded APKs, decompiled code, app metadata and evidence | Confidentiality and controlled retention; APKs may contain credentials, proprietary code and personal data. |
| Findings, score, warnings and reports | Integrity, provenance, correct ownership, and availability; users must see coverage limitations and not mistake a score for proof of safety. |
| User accounts, scrypt password hashes, session cookies and AI credentials | Confidentiality, integrity, expiration/revocation and least privilege. |
| SQLite database, upload directory, transient work, logs, exports and backups | Protect against unauthorized read/write, accidental retention and corruption. |
| Scanner service, host resources, container and network | Availability and containment when handling attacker-controlled inputs. |
| Competition task data, organizer systems and other teams | Stay within explicit rules; prevent prohibited disclosure and interference. |

### Actors

- **Authorized operator/user:** can sign in, upload files and read their own scans; may make mistakes or use sensitive data.
- **Malicious or compromised authenticated user:** can submit hostile APKs, generate workload, manipulate content and try to reach other users' scans.
- **Unauthenticated party:** may attempt login abuse, session theft, or access to the exposed front door.
- **APK author:** controls archive structure, manifest, resources, strings and code consumed by tools, reports and possibly AI.
- **External AI provider/gateway and dependency maintainers:** separate trust domains; responses, packages, downloads and services can fail or be compromised.
- **Local host administrator or compromised container/service:** can potentially access shared data, credentials and other users' results. The design does not protect against a malicious host administrator.

### Trust boundaries

1. Browser/network ↔ Caddy/TLS ↔ internal Compose network. `localhost` TLS and internal networking are deployment choices, not proof that host ports or other containers are inaccessible to every adversary.
2. Unauthenticated client ↔ authentication; authenticated user ↔ owner-scoped resources. Scan IDs are identifiers, not authorization tokens.
3. Untrusted APK ↔ archive checks, native/JVM decompilers, XML/regex analyzers and their filesystem/process environment. Non-root containers reduce privilege but are not an independent per-scan sandbox.
4. Backend ↔ host-mounted `data/`, samples, persistent SQLite and local exports; access to these bypasses application-level owner checks.
5. APK-derived content ↔ HTML/PDF/React rendering and logs; content must remain data, not executable markup or instructions.
6. APK-derived content ↔ optional external AI provider/gateway; outbound data and AI replies are both untrusted. A model response is not an authoritative security decision.
7. Build-time package sources ↔ container images and runtime tools; runtime safety depends on the integrity of these inputs.
8. CI pipeline ↔ scanner container: the pipeline supplies the APK, optional AI credentials and a writable output folder, and trusts the exit code to gate the build.

## 4. Threats and prioritized treatment

Priority is a qualitative assessment of this local, authenticated deployment: **High** means a plausible failure with major confidentiality, integrity or availability impact; **Medium** requires stronger preconditions or has more limited impact; **Low** is a narrower concern. These are not measured probabilities. Controls are described as implemented, not as guarantees. Recommendations are not implemented by this document.

| ID / STRIDE | Priority and scenario | Existing controls / evidence | Residual risk and recommended treatment |
|---|---|---|---|
| T1 — Tampering / elevation | **High:** a crafted APK exploits a decompiler/parser or escapes its intended output area, exposing the service, stored APKs, sessions or configured credentials. | Archive traversal, absolute paths, symlinks, declared sizes/ratios and entry count are checked; subprocesses use argument lists and timeouts; backend Docker image runs as a non-root user ([runner.py:28-78](backend/app/decompile/runner.py#L28-L78), [backend/Dockerfile:23-36](backend/Dockerfile#L23-L36)). | ZIP metadata and non-root execution are not a security boundary against parser vulnerabilities. Tools run under the backend identity with access to the runtime environment and mounts, rather than in a disposable per-scan sandbox. Isolate each scan in a hardened, unprivileged, ephemeral worker/container with no secrets or network, read-only inputs and strict filesystem, CPU, memory, process and output limits. Patch and verify tools. |
| T2 — Information disclosure | **High:** APK content, credentials or personal/confidential task material reaches an external AI provider, a gateway, reports, logs or another person. | AI is disabled without credentials; the code masks selected secret patterns in snippets/evidence; some secret-specific rules mask matching values ([triage.py:51-84](backend/app/ai/triage.py#L51-L84), [loader.py:78-84](backend/app/rules/loader.py#L78-L84)). | Masking is heuristic and preserves parts of longer matches; neighboring snippet text, metadata and other fields may remain sensitive. It is not a DLP or compliance guarantee. Rule masking only replaces the matched value, not every secret in surrounding lines. **For competition use, keep external AI disabled unless the permitted-service rules and every outgoing field are independently verified to exclude all prohibited material; if uncertain, do not send.** Prefer local-only analysis and synthetic data. Avoid logging raw tool output, prompts or sensitive evidence; review exports and retention. |
| T3 — Tampering / information disclosure | **High:** malicious APK text manipulates AI review, causing an important finding to be marked as a high-confidence false positive and improving the displayed grade, or contaminates generated advice. | System instructions mark scanned content as untrusted; a regex discards reviews for certain suspicious snippets/evidence/paths; output is schema-validated and unknown IDs are ignored ([triage.py:89-136](backend/app/ai/triage.py#L89-L136), [triage.py:214-245](backend/app/ai/triage.py#L214-L245)). | Pattern matching and schema validation cannot establish truth or prevent all prompt injection; other fields and batch context can affect responses. AI false positives currently affect scoring ([masvs.py:25-26](backend/app/scoring/masvs.py#L25-L26)). Keep the original rule-based score visible and do not suppress findings or raise security grades solely on AI judgment; require explicit human review, preserve provenance and treat suggested fixes as untrusted. |
| T4 — Denial of service | **High:** an authenticated user submits many APKs or inputs that consume CPU, memory, disk, subprocess output, database capacity or AI quota. | Upload, archive-entry, declared-unpacked-size, compression-ratio, tool-timeout and some analyzer file limits exist ([config.py:11-19](backend/app/core/config.py#L11-L19)); Caddy limits request bodies ([Caddyfile:11-14](Caddyfile#L11-L14)). | Limits do not bound total concurrent scans, generated decompiler output, subprocess capture, native memory or persistent uploads. Background jobs and AI review lack a visible global queue/quota in the reviewed path. Add bounded queues, per-user quotas, concurrency/backpressure, disk quotas, process-tree timeouts and container resource limits; define safe failure and cleanup behavior. Do not conduct resource-exhaustion testing outside the competition's authorized own environment. |
| T5 — Information disclosure / tampering | **High:** a local host/container compromise, overly permissive data directory, backup or lost export exposes or modifies uploads, password hashes, session records and reports for all users. | Scan APIs enforce owner filtering; `.env`, `data/` and sample APKs are ignored by Git ([.gitignore:1-6](.gitignore#L1-L6)); decompiled work is normally removed in `finally`. | Owner filtering does not protect the shared backend filesystem or database. Uploaded APKs and results persist under the mounted data directory; no automatic retention/deletion policy is visible in the reviewed paths. Crashes may leave work or temporary files. Restrict host/backup access, encrypt storage where appropriate, define and implement retention and secure cleanup, and protect exports and logs. Deleting a user does not delete their scans. |
| T6 — Spoofing / information disclosure | **Medium:** password guessing, stolen session cookies or a compromised browser allows account access and report disclosure. | Scrypt password hashes, random server-side session IDs stored as hashes, expiration, revocation on password change/logout, HttpOnly/Secure/SameSite=Strict cookies, generic failed-login responses and a five-failure throttle exist ([auth.py:27-60](backend/app/api/auth.py#L27-L60), [core/auth.py:37-71](backend/app/core/auth.py#L37-L71), [db.py:127-152](backend/app/db.py#L127-L152)). | Throttling is in-memory and keyed by client address **and** username; restart/multiple workers reset or split state, and proxy client-address behavior must be verified before relying on per-client limits. Enforce strong unique credentials, protect TLS and endpoints, use centralized rate limiting with bounded state, and consider MFA for nonlocal deployment. Secure cookies are disabled in documented plain-HTTP development mode. |
| T7 — Authorization / information disclosure | **Medium:** user lifecycle changes expose old results to a new user with the same username. | Scans are filtered by owner username ([db.py:190-205](backend/app/db.py#L190-L205)). | Deleting a user leaves scans, and ownership is stored as a username rather than an immutable account identifier ([db.py:112-116](backend/app/db.py#L112-L116), [db.py:156-162](backend/app/db.py#L156-L162)). Recreating that username can make old scans visible to the new account. Use immutable user IDs and explicit deletion/retention semantics; test deletion and recreation. |
| T8 — Tampering / misleading results | **High:** partial decompilation, skipped files/libraries, rule gaps, analyzer failure or incorrect AI classification leads to a clean-looking score and unsafe decisions. | Partial output and analyzer failures generate warnings; a decompiler that produces no manifest or no source code makes the scan fail (web: failed scan; CI: exit code `2`) instead of returning a clean grade (`require_usable_output` in [runner.py](backend/app/decompile/runner.py)); Flutter/React Native limitations are surfaced; severity caps and deterministic scoring exist ([pipeline.py:23-37](backend/app/pipeline.py#L23-L37), [pipeline.py:53-75](backend/app/pipeline.py#L53-L75), [masvs.py:13-16](backend/app/scoring/masvs.py#L13-L16)). | The score starts at 100 per category and missing coverage can look favorable; static regex/manifest checks cannot establish runtime security. Some library paths, native engines and oversized files are deliberately skipped ([base.py:18-40](backend/app/analyzers/base.py#L18-L40), [base.py:111-124](backend/app/analyzers/base.py#L111-L124), [base.py:157-183](backend/app/analyzers/base.py#L157-L183)). Clearly label incomplete scans, coverage and warnings; distinguish unknown from passed; require manual review and independent testing within scope. The sample benchmark is a tuned regression set, not a general accuracy measurement ([README.md:267-280](README.md#L267-L280)). |
| T9 — Tampering / elevation | **Medium:** APK-derived strings or AI output become executable content in the UI, exported HTML or PDF, or result in unsafe downstream behavior. | Jinja autoescaping is enabled and reports are designed as self-contained documents ([render.py:1-4](backend/app/report/render.py#L1-L4), [render.py:125-150](backend/app/report/render.py#L125-L150)). | Escaping must remain correct across every output context and future frontend change; AI-generated fixes are not trusted code. Test hostile strings in HTML, JSON and PDF exports; maintain context-aware escaping, avoid rendering untrusted HTML, apply a restrictive CSP where feasible and manually review any generated code. |
| T10 — Tampering / supply chain | **High:** a compromised dependency, unverified downloaded tool, sample or container image runs with the build or service's privileges, or introduces misleading analysis. | apktool and jadx versions are specified and frontend dependency versions/lockfile exist ([backend/Dockerfile:3-21](backend/Dockerfile#L3-L21), [frontend/package.json:12-31](frontend/package.json#L12-L31)). | Dockerfile downloads release artifacts without an explicit checksum/signature check; Python dependencies are ranges and base images use mutable tags ([backend/pyproject.toml:5-14](backend/pyproject.toml#L5-L14), [backend/Dockerfile:1-21](backend/Dockerfile#L1-L21)). Sample fetches also lack checksum verification ([scripts/fetch_samples.sh:6-18](scripts/fetch_samples.sh#L6-L18)). Pin and verify trusted artifacts and image digests, lock dependencies, track updates/licences and produce an inventory. Obtain samples only through allowed channels and do not presume the script or internet access is authorized. |
| T11 — Spoofing / information disclosure | **Medium:** an unsafe deployment exposes internal services, trusts an inappropriate certificate authority or sends AI credentials to an unintended gateway. | Caddy provides local TLS and security headers; Compose does not publish backend/frontend ports ([Caddyfile:8-25](Caddyfile#L8-L25), [docker-compose.yml:1-35](docker-compose.yml#L1-L35)). | Published host ports, the Compose network and local CA have different trust properties; trusting a local CA is a host-wide security decision. `ANTHROPIC_BASE_URL` can redirect AI requests and credentials to a configured gateway ([triage.py:170-185](backend/app/ai/triage.py#L170-L185)). Restrict host/network access, protect CA private keys, verify certificates and gateway configuration, and use only permitted services. The frontend container runs the Vite development server ([frontend/Dockerfile:1-7](frontend/Dockerfile#L1-L7)); do not treat it as a hardened production deployment. |
| T12 — Repudiation / operational failure | **Medium:** an operator cannot reconstruct who accessed or changed sensitive data, or a crash leaves incomplete jobs/files. | Scan records contain an owner and creation time; startup marks interrupted queued/running scans failed ([db.py:53-69](backend/app/db.py#L53-L69), [db.py:156-164](backend/app/db.py#L156-L164)). | There is no demonstrated comprehensive, tamper-resistant audit trail or crash-safe deletion. Add privacy-preserving event/audit records, alerting, safe startup cleanup and recovery procedures without recording secrets or prohibited data. |
| T13 — CI integration: information disclosure / tampering / misleading results | **Medium:** in a CI pipeline, the AI key leaks through logs or untrusted pull requests; the scanner image is built from a branch that changes or is compromised; report artifacts expose findings; a weak or misconfigured policy lets an insecure build pass. | Fails closed: an unreadable app or unwritable report gives exit code `2`, never a pass; the default policy fails on any high finding; the printed summary shows only titles and locations, never evidence; the README examples mount the APK read-only and write reports to a separate folder; the key is read only from the environment and never printed ([cli.py](backend/app/cli.py), [README.md](README.md)). | Store the AI key as a protected CI secret and never expose it to workflows from untrusted forks. Build the scanner from a pinned commit or tag, not a moving branch. Restrict access to and retention of report artifacts. Choose the policy deliberately (`--fail-on none` never fails on findings). Docker-in-Docker (GitLab) runs privileged; use dedicated runners. Run the AI review only where permitted (see T2). |

## 5. Security controls and limitations by component

- **Authentication and authorization:** the scan router has an authentication dependency, and scan-specific reads and cache lookups use the current owner. The health endpoint is public; login is public; logout accepts an optional session cookie ([backend/app/api/scans.py:22-24](backend/app/api/scans.py#L22-L24), [backend/app/api/auth.py:27-75](backend/app/api/auth.py#L27-L75), [backend/app/main.py:38-40](backend/app/main.py#L38-L40)). Do not rely on hidden IDs or the frontend for access control.
- **Transport and browser:** local Caddy uses an internal CA, HSTS, `nosniff`, frame denial and a referrer policy. CORS has an explicit origin list; it is not a substitute for authentication or CSRF protection ([backend/app/main.py:26-33](backend/app/main.py#L26-L33)). SameSite cookies mitigate many cross-site requests; review CSRF/origin protections and TLS/cookie settings for any changed deployment.
- **Processing:** ZIP checks use archive metadata, not a guarantee of safe decompression. Each decompiler has a timeout, but captured output and aggregate resources are not comprehensively capped. Processing untrusted APKs can still exercise vulnerable parsers even though the APK itself is not intentionally launched.
- **Data minimization:** only specific secret matches are masked by rule and entropy analyzers; surrounding content, unrecognized credentials, personal data, metadata and raw APKs can remain. AI masking covers only selected text fields and patterns. Do not claim all secrets are masked.
- **Results:** reports use escaped templates, and AI output is validated structurally, not for correctness. AI availability is optional; the initial rule-based report remains usable. A high grade, lack of findings, or a successful test suite is not proof that an APK is safe or MASVS-compliant.
- **Persistence:** SQLite stores results and password/session hashes; uploaded files persist by digest in `data/uploads`. Work directories are normally cleaned, but abrupt process termination or host failures can leave remnants. A user deletion leaves scan records; there is no documented per-scan retention/deletion endpoint in the reviewed code.

## 6. Recommended action plan

### Before a competition demo

1. Confirm the task description, briefing, network/service permissions and authorized test environment. Demo only with synthetic data and the team's own solution. Do not probe organizers, other teams or third-party systems. If uncertain, stop and ask through the team lead.
2. Disable external AI credentials by default. Enable only when permitted and after independently ensuring no prohibited credentials, personal data or task material marked confidential can be transmitted. Partial masking is insufficient. Clearly state whether AI was enabled and declare tools/models as required.
3. Use a dedicated local environment, strong unique accounts and protected host storage. Verify the Caddy certificate and isolate host ports/network. Avoid real or sensitive APKs and protect/delete temporary artifacts according to an agreed retention procedure.
4. Present rule findings, coverage warnings and limitations honestly. Check fixes manually; do not describe the grade as certification or imply dynamic testing.

### Before broader or multi-user deployment

1. Isolate each scan in a network-restricted disposable worker without service credentials; add CPU, memory, process, disk and output limits and a bounded job queue.
2. Implement lifecycle-safe immutable user IDs, explicit retention/deletion and backup protections. Keep rule-only scores and provenance independently of AI review.
3. Lock and verify build dependencies, downloaded tools and images; replace the development frontend server with a hardened deployment. Review security headers, session/CSRF handling, rate limiting and auditing under the intended proxy and worker topology.
4. For CI use: pin the scanner image to a commit or tag, keep the AI key in protected CI secrets, and restrict report artifacts.
5. Add regression tests for secret leakage in neighboring lines and metadata, prompt injection, malicious output escaping, account deletion/recreation, concurrent jobs and interrupted cleanup. Run only authorized, non-disruptive tests in the team's own environment.

## 7. Validation status and open assumptions

- This document is based on static source review; no external target was contacted or scanned and no APK or decompiler was executed for this assessment. The existing test files demonstrate intended behaviors but were not run as part of this documentation exercise.
- Check actual organizer announcements and the task-specific description, especially whether external AI services, downloads, samples and internet access are permitted. This document cannot decide those facts.
- Confirm deployment topology, host access controls, resource quotas, retention expectations, and whether APKs may contain proprietary or regulated information before using the service beyond a synthetic-data demonstration.
- Resolve any ambiguities about competition restrictions with the organizers.

### Update: CI integration (2026-12-06)

The following was added after the assessment above and verified by running it, within the team's own environment and using the project's own sample APKs only:

- `python -m app.cli scan` was run from the backend Docker image on the DIVA sample under the image's own user and under an unrelated user id (as CI machines use), with the APK folder mounted read-only. Result: grade D, 8 high findings, exit code `1`; JSON, HTML and PDF reports written. The copy-in/copy-out flow used for GitLab Docker-in-Docker was run the same way.
- Running the scan with jadx unavailable gave exit code `2` ("jadx could not decompile any code"), not a pass. Before this change, a decompiler failure produced a clean grade A; that case is now covered by unit tests for both the CLI and the web app.
- Unit tests cover the policy options, exit codes, report writing and the AI false-positive rule (`backend/tests/test_cli.py`). The GitHub Actions and GitLab examples in the README have not been run on those services.
- Line references in sections 2–5 point to the code as reviewed and may have shifted slightly with these changes.
