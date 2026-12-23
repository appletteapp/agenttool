# Sealant: plan

Source of truth: `docs/BRIEF.md`. This file covers the repo layout, a first draft of the data model and API, the M0 task list, and every assumption. Data model and API are drafts: each later milestone revisits its slice before building.

## 1. Repo layout

Rooted in this folder (not a `sealant/` subfolder).

```text
./
├── CLAUDE.md                     # verbatim from the brief
├── CHANGELOG.md
├── .env.example                  # every key, no values
├── .gitignore                    # .env, target/, node_modules/, playwright artefacts
├── Cargo.toml                    # workspace; shared lints (unwrap_used, expect_used = deny)
├── Cargo.lock                    # committed
├── rust-toolchain.toml           # stable + rustfmt + clippy
├── clippy.toml                   # disallowed-types: reqwest::Client, reqwest::ClientBuilder
├── deny.toml                     # cargo-deny: licences, advisories, bans, sources
├── .sqlx/                        # sqlx offline query data, committed (from M1)
├── docs/                         # BRIEF.md (never edited), PLAN.md, the split docs
├── crates/
│   ├── api/                      # bin: Axum API, /healthz, SSE, auth, webhooks
│   ├── worker/                   # bin: job loop, runs checks and AI tasks
│   ├── scanner-core/             # Check trait, ScanContext, Finding, scheduler, scoring
│   │   └── presets/*.toml
│   ├── checks/                   # one module per family: secrets, backend, auth, llm, web, infra, code
│   ├── safe-http/                # lib: SSRF-safe client; bin `egress-proxy` for Chromium
│   ├── browser/                  # chromiumoxide wrapper (M2)
│   ├── js-analysis/              # oxc, secret rules, source maps (M2)
│   ├── ai/                       # LlmProvider, providers, prompts/, schemas/, evals/ (M4)
│   ├── billing/                  # PaymentProvider, Paystack, Hubtel (M6)
│   ├── db/                       # sqlx models + migrations/
│   ├── crypto/                   # envelope encryption (M3/M4)
│   └── cli/                      # `sealant scan <url>` (M9)
├── apps/web/                     # React 19 + TS strict + Vite + Tailwind v4
│   ├── src/lib/adapters/         # the only place hooks are allowed
│   ├── src/components/           # Button, Input, Tag, Panel, Dialog, Rail
│   ├── src/routes/               # each route inside an ErrorBoundary class
│   ├── eslint-rules/             # local rule: no hooks outside adapters
│   └── e2e/                      # Playwright
├── fixtures/vuln-lab/            # Cargo package `vuln-lab`; binds 127.0.0.1 only
│   ├── src/                      # one module per fixture app, each with a clean twin
│   └── apps/<app>/{vuln,clean}/  # static bundles, HTML, planted files
├── deploy/
│   ├── docker-compose.yml        # postgres, api, worker, chromium, egress, web, caddy, ollama (profile)
│   ├── Caddyfile
│   └── egress-firewall.nft       # blocks private ranges + metadata on the scan network
├── scripts/ci.sh                 # same steps as CI, runnable locally
├── .github/workflows/ci.yml      # actions pinned by commit SHA
└── .claude/agents/security-reviewer.md
```

Crates that have nothing to do until a later milestone (`browser`, `js-analysis`, `ai`, `billing`, `crypto`, `cli`) are **not created in M0**. Each arrives with the milestone that needs it.

## 2. Data model (first draft)

PostgreSQL 16. All ids are `uuid` (v7, generated in Rust) unless noted. All timestamps are `timestamptz`. `M<n>` marks when a table arrives.

### Identity and tenancy

| Table | Key columns | Indexes and constraints |
| --- | --- | --- |
| `guest_sessions` (M1) | id, token_hash (sha256 of cookie), ip_prefix (`inet`, /32 or /64), created_at, expires_at (+24 h), claimed_by_workspace_id null | unique token_hash; index expires_at |
| `users` (M3) | id, email (citext), email_verified_at, password_hash null (argon2id), totp_secret_enc null, created_at | unique email |
| `oauth_identities` (M3) | user_id, provider (`github`/`google`), subject | unique (provider, subject) |
| `sessions` (M3) | tower-sessions Postgres store | its own schema |
| `workspaces` (M3) | id, name, kind (`personal`/`team`), plan_id, require_owner_2fa, keep_off_cloud_ai | |
| `memberships` (M3) | workspace_id, user_id, role (`owner`/`admin`/`member`/`viewer`) | pk (workspace_id, user_id) |
| `audit_log` (M3) | id, workspace_id null, user_id null, action, target, ip_prefix, at, meta jsonb (never secrets) | index (workspace_id, at) |

### Scans

| Table | Key columns | Indexes and constraints |
| --- | --- | --- |
| `scans` (M1) | id, workspace_id null, guest_session_id null, target_url, target_host, preset_id, max_mode, verified_at_start bool, status (`queued`/`running`/`done`/`failed`/`cancelled`), grade, score, ai_cost_credits, created_at, started_at, finished_at, expires_at | **CHECK exactly one of workspace_id, guest_session_id**; index (workspace_id, created_at desc); index (guest_session_id); index (target_host, created_at) |
| `jobs` (M1) | id bigserial, kind (`scan`/`retest`/`monitor`), scan_id, status (`queued`/`running`/`done`/`failed`), run_after, locked_at, locked_by, attempts, last_error | **partial index (run_after) where status = 'queued'**, claimed with `FOR UPDATE SKIP LOCKED`; a lock older than 12 min (scan hard stop 10 min + margin) is reclaimed |
| `scan_events` (M1) | id bigserial, scan_id, stage, kind, payload jsonb, at | index (scan_id, id). SSE resumes with `id > Last-Event-ID` |
| `findings` (M1) | id, scan_id, workspace_id null, check_id, family, title, severity, confidence, cwe, owasp, location jsonb, evidence text (≤ 8 KB, already redacted), secret_fingerprint null (sha256 + first4/last4, **no value column exists**), impact, fix, status, dedupe_key, first_seen, last_seen | index (scan_id, severity); **unique (workspace_id, dedupe_key)** on a separate `finding_tracks` table so per-scan rows stay immutable |
| `finding_tracks` (M3) | workspace_id, dedupe_key, status, status_reason, first_seen, last_seen | pk (workspace_id, dedupe_key) |
| `fix_prompts` (M4) | finding_id, builder, prompt, prompt_version, model | pk (finding_id, builder) |
| `ai_outputs` (M4) | id, scan_id, task, provider, model, prompt_version, input_tokens, output_tokens, cost_credits, schema_valid | index scan_id |
| `host_daily_counters` (M1) | host, day (`date`), unverified_scans, running_scans | pk (host, day). **Shared across every user and guest**, enforces 20 unverified a day and 3 concurrent per host |
| `ip_daily_counters` (M1) | ip_prefix, day, guest_scans | pk (ip_prefix, day). Guest limit of 3 a day per /32 or /64 |
| `scanner_optouts` (M1) | host, checked_at, opted_out | pk host. Cache of DNS TXT `sealant-optout` |

### Verification, keys and accounts for scanning

| Table | Key columns | Indexes and constraints |
| --- | --- | --- |
| `domains` (M3) | id, workspace_id, host, method (`dns`/`file`/`meta`), token, verified_at null, last_checked_at, covers_subdomains (true only for dns) | unique (workspace_id, host) |
| `ai_keys` (M4) | id, workspace_id, provider, base_url null, wrapped_dek, nonce, ciphertext, last4, monthly_cap_credits null | index workspace_id |
| `workspace_deks` (M4) | workspace_id, wrapped_dek, master_key_version | pk workspace_id |
| `model_choices` (M4) | workspace_id, task, primary (provider, model), fallback (provider, model) | pk (workspace_id, task) |
| `test_accounts` (M5) | id, workspace_id, domain_id, label, login_recipe jsonb, password_enc null, saved bool | deleted after the scan unless `saved` |

### Billing (M6)

| Table | Key columns | Indexes and constraints |
| --- | --- | --- |
| `plans` | id (`guest`/`free`/`builder`/`team`/`agency`), limits jsonb, prices jsonb (USD + GHS, monthly + yearly) | |
| `subscriptions` | workspace_id, plan_id, provider, provider_ref, status, period_end, grace_until | unique (provider, provider_ref) |
| `usage_counters` | workspace_id, period_start, scans, credits | pk (workspace_id, period_start) |
| `payment_events` | provider, event_id, received_at, verified bool, processed_at | **unique (provider, event_id)**, so each event is processed once |

### Reports and monitoring (M7)

| Table | Key columns | Indexes and constraints |
| --- | --- | --- |
| `share_links` | id, scan_id, token_hash (sha256 of a 128-bit token), expires_at (+7 d), revoked_at | unique token_hash |
| `monitors` | id, workspace_id, target_url, preset_id, cadence, next_run_at, paused | index next_run_at where not paused |
| `notification_channels` | id, workspace_id, kind, config_enc | |

### Row-level security (M3)

- The API connects as `sealant_app`, which does **not** own the tables. Every tenant table has `ENABLE` and `FORCE ROW LEVEL SECURITY`.
- Each request runs in a transaction that starts with `SET LOCAL app.workspace_ids = '<ids>'` and `SET LOCAL app.guest_session_id = '<id>'`.
- The policy for `scans`, `findings` and related tables is: `workspace_id = ANY(current_setting('app.workspace_ids')::uuid[]) OR guest_session_id = current_setting('app.guest_session_id', true)::uuid`.
- The worker connects as `sealant_worker`, a separate role with `BYPASSRLS`. It reads only the scan it locked.
- **Claiming guest scans (M3):** in one transaction, set `workspace_id`, clear `guest_session_id` and mark the guest session claimed. Only the session that owns the cookie can claim.
- **In M1**, before row-level security exists, every scan query filters on `guest_session_id` in SQL.

## 3. API (first draft)

Callers: **public** = anyone; **guest** = holds a guest-session cookie (Turnstile passed at creation); **member+** = signed in with that role or higher in the workspace in the path or body; **signed** = provider signature verified, then re-fetched from the provider. Every state-changing cookie route needs an Origin check and a CSRF token (from M3; in M1 the Origin check plus SameSite=Lax).

| Method and path | Caller | Milestone | Notes |
| --- | --- | --- | --- |
| GET `/healthz` | public | M0 | `{status:"ok"}`; DB ping from M1 |
| POST `/api/guest/session` | public | M1 | Turnstile token in the body; sets the cookie (HttpOnly, Secure, SameSite=Lax, 24 h) |
| POST `/api/scans` | guest, member+ | M1 | url, preset, options. Runs intake, the SSRF guard, quotas, per-host limits and opt-out, then enqueues |
| GET `/api/scans/:id` | owner of scan | M1 | Scan plus findings. Redacted for guests and unverified scans |
| GET `/api/scans/:id/events` | owner of scan | M1 | SSE; honours `Last-Event-ID` |
| POST `/api/scans/:id/cancel` | owner, member+ | M1 | Per-scan kill switch |
| GET `/api/presets` | public | M1 | Filtered by caller plan |
| POST `/api/auth/signup`, `/login`, `/logout`, `/verify-email`, `/magic-link`, `/magic-link/consume` | public | M3 | Rate-limited; HIBP range check on signup |
| GET `/api/auth/oauth/:provider/start`, `/callback` | public | M3 | github, google; state + PKCE |
| POST `/api/auth/totp/enroll`, `/totp/verify` | signed-in | M3 | |
| GET `/api/me`; GET `/api/sessions`; DELETE `/api/sessions/:id` | signed-in | M3 | |
| POST `/api/guest/claim` | signed-in + guest cookie | M3 | Moves guest scans into the personal workspace |
| GET, POST `/api/workspaces`; GET, PATCH `/api/workspaces/:ws` | member+ / owner | M3 | |
| GET, POST, PATCH, DELETE `/api/workspaces/:ws/members` | admin+ | M3 | Session rotation on role change |
| GET `/api/workspaces/:ws/scans` | viewer+ | M3 | |
| PATCH `/api/workspaces/:ws/findings/:key` | member+ | M3 | Status: fixed, accepted_risk (reason), false_positive |
| GET, POST, DELETE `/api/workspaces/:ws/domains`; POST `.../domains/:id/check` | admin+ (read: viewer+) | M3 | Verification wizard and "Check now" |
| GET `/api/workspaces/:ws/audit` | admin+ | M3 | |
| GET, POST, DELETE `/api/workspaces/:ws/ai-keys`; POST `.../ai-keys/:id/test` | admin+ | M4 | Returns last4 only |
| GET, PUT `/api/workspaces/:ws/models` | admin+ | M4 | Primary and fallback per task |
| POST `/api/scans/:id/ai-bridge/:task_id` | owner of scan | M4 | Browser posts Ollama results back; schema-validated |
| POST `/api/scans/:id/findings/:fid/retest` | member+ | M5 | |
| GET, POST, DELETE `/api/workspaces/:ws/test-accounts` | admin+ | M5 | |
| POST `/api/admin/kill-switch` | operator token | M5 | Global stop |
| GET `/api/plans` | public | M6 | Prices in USD and GHS |
| POST `/api/workspaces/:ws/billing/checkout` | owner | M6 | Paystack or Hubtel |
| GET `/api/workspaces/:ws/usage` | viewer+ | M6 | |
| POST `/api/webhooks/paystack` | signed | M6 | HMAC-SHA512 over the raw body, then re-fetch the transaction; once per event id |
| POST `/api/webhooks/hubtel` | callback, untrusted | M6 | Body ignored except the reference; confirmed through the status API |
| GET `/api/scans/:id/export/:format` | viewer+ | M7 | md, pdf, json, sarif (by plan) |
| POST, DELETE `/api/scans/:id/share` | admin+ | M7 | Verified scans only |
| GET `/api/share/:token` | public with token | M7 | Never shows secret values |
| GET `/api/badge/:token.svg` | public | M7 | Grade only |
| CRUD `/api/workspaces/:ws/monitors`, `/notifications` | admin+ | M7 | Webhook URLs go through safe-http |
| POST `/api/workspaces/:ws/sources/github`, `/zip`, `/openapi` | member+ | M8 | ZIP 50 MB cap, never executed |

The OpenAPI spec is generated by utoipa from M1. The frontend types are generated from it by openapi-typescript.

## 4. M0 task list (in order)

**Blocked** = needs Rust or Docker, which are not installed yet. Everything else can be built and verified now.

1. `git init -b main`; first commit holds `docs/BRIEF.md`, `docs/KICKOFF.md` and this plan; then branch `m0-foundations`.
2. Split the brief verbatim (KICKOFF Step 3 table) into `CLAUDE.md`, `.claude/agents/security-reviewer.md`, `docs/SPEC.md`, `CHECKS.md`, `PRESETS.md`, `AI.md`, `THREAT_MODEL.md`, `PLANS.md`, `DESIGN.md`, `MILESTONES.md` and `OPEN_QUESTIONS.md`. `BRIEF.md` stays untouched.
3. `CHANGELOG.md`, `.env.example` and `.gitignore`.
4. **Web app** (`apps/web`): Vite, React 19, TS strict, Tailwind v4 via `@tailwindcss/vite`, the `@theme` tokens from the brief, Fontsource Archivo and Martian Mono, React Router 7 (declarative), MobX, Phosphor and Radix.
   - Adapters: `withRouter`, `withTheme` (light, dark, system) and `withMediaQuery`.
   - A class `ErrorBoundary` around each route.
   - Scripts: `typecheck`, `lint`, `test`, `e2e`.
5. **ESLint rule:** a local rule that flags any `use[A-Z]*` call or hook import outside `src/lib/adapters/`. A Vitest test runs ESLint on a bad sample and asserts it fails, plus a good sample that passes. This covers checklist item 4.
6. **Base class components:** Button, Input, Tag (filled, outlined and hatched shapes, word always shown, clipped corners and punched hole), Panel, Dialog (Radix inside a class) and Rail. Each gets a Vitest test.
7. **`/design-system` route** showing every token and component in light and dark, with a Playwright test that checks both themes (checklist item 3).
8. **Blocked: Cargo workspace.** Root `Cargo.toml` with workspace lints (`clippy::unwrap_used`, `clippy::expect_used` = deny, allowed in tests), `clippy.toml` banning `reqwest::Client` and `reqwest::ClientBuilder`, `rust-toolchain.toml` and `deny.toml`.
   - M0 crates: `api` (Axum, `/healthz`, tracing with the redacting field layer stubbed), `scanner-core` (Check trait, Finding and Severity types, plus scoring and grade functions with tests, since they are pure), `safe-http` (crate skeleton plus the `vuln-lab` feature's `compile_error!` guard for release builds; the real client comes in M1), `db` (sqlx migrate setup, empty first migration) and `worker` (bin that starts and idles).
9. **Blocked: vuln-lab** (`fixtures/vuln-lab`, package `vuln-lab`, binds 127.0.0.1 only), with its first two apps:
   - **express-api:** imitates Express (`X-Powered-By`). The vulnerable twin has missing headers, a reflective CORS policy with credentials, an exposed `/.env` and `/.git/HEAD`, and a cookie without flags. The clean twin has none of these. Serves HTTP plus HTTPS from a test CA generated by `rcgen` at startup.
   - **vite-supabase:** static Vite build output containing a planted `service_role` JWT, a `VITE_` secret, a source map and `dangerouslyAllowBrowser`, plus a fake PostgREST root. The clean twin has the anon key only. Both are consumed starting in M2.
   - Smoke tests that each app starts and serves.
10. **Blocked: deploy.** `deploy/docker-compose.yml` (postgres, api, worker, chromium, egress placeholder, web, caddy, ollama under a profile), Dockerfiles (multi-stage, non-root), `Caddyfile` and `egress-firewall.nft` as a draft. Chromium gets non-root, read-only, a seccomp profile and limits.
11. **CI:** `scripts/ci.sh` runs fmt, clippy, test, cargo-deny, cargo-audit, then pnpm typecheck, lint, test, e2e and audit. `.github/workflows/ci.yml` calls the same steps, with actions pinned by SHA. Verify by running `scripts/ci.sh` on a fresh local `git clone` (blocked for the Rust half).
12. Run all checks; run the security-reviewer subagent on `main...m0-foundations`; fix findings; tick `docs/MILESTONES.md`; CHANGELOG entry; commits; report.

If Rust and Docker are still missing when I reach task 8, I'll build and verify tasks 1 to 7, write tasks 8 to 11 as files, and report the Rust and Docker checks as not run.

## 5. Assumptions

Accepted from the Step 1 questions (you replied "continue"):

1. You install Rust (rustup) and Docker Desktop yourself. Until then, gates that need them stay open and are reported as not run.
2. The repo root is this folder. I run `git init -b main` with the docs as the first commit.
3. vuln-lab is one Rust crate that imitates each stack (static bundles, fake PostgREST, Next.js version markers). It does not run real Express, Next.js or Supabase.
4. Tests and e2e start the API and worker natively against vuln-lab on 127.0.0.1. Compose is for running the app. The `vuln-lab` feature lets safe-http reach 127.0.0.1 on any port, in debug builds only, and a `compile_error!` stops release builds that enable it.
5. DNS checks go through a resolver trait over hickory. Tests use an in-memory fake resolver.
6. Legacy TLS 1.0/1.1 detection uses the `openssl` crate (vendored), in the worker only. If the fixture can't serve TLS 1.0 on macOS, that one check is deferred and reported.
7. The brief's passive list stands: signature-only exposed-file checks, a 512-byte read cap and Gentle intensity on unverified domains.
8. The Supabase table check uses `HEAD` with `Prefer: count=exact` instead of `limit=1`, so row contents are never fetched. This is reported as a change from the brief in M5.
9. CI is a GitHub Actions workflow plus `scripts/ci.sh`. "Passes on a clean clone" is shown by running the script on a fresh local `git clone`.
10. M1 guest sessions use a `guest_sessions` table and a random token in an HttpOnly cookie, with nullable `workspace_id` and `guest_session_id` on `scans`. M3 adds tower-sessions and the claim flow.
11. `X-Forwarded-For` is trusted only from the configured Caddy address. IPv6 clients are grouped by /64.
12. Free keeps active checks on one verified domain, as the plan tables say. The open question stays open.
13. Turnstile uses Cloudflare's published test keys in CI, checked against Cloudflare's docs in M1.

New in this plan:

14. The clippy command is `cargo clippy --all-targets -- -D warnings`, the stricter of the two.
15. Crates with no M0 work (`browser`, `js-analysis`, `ai`, `billing`, `crypto`, `cli`) are created in the milestone that needs them, not as empty stubs.
16. The egress proxy is a binary inside `safe-http` (`egress-proxy`), sharing the same guard code, with its own Compose service. It's a placeholder in M0 and is built in M2, when Chromium needs it.
17. The M1 TLS check uses its own certificate verifier that records problems instead of refusing the connection. It lives inside that check only, so a bad certificate becomes a finding rather than an error. Every other client keeps normal verification.
18. Findings stay immutable per scan. Cross-scan status (fixed, accepted risk, false positive, first and last seen) lives in `finding_tracks`, keyed on `(workspace_id, dedupe_key)`.
19. The worker uses a separate Postgres role with `BYPASSRLS` and only touches the scan it locked. The API role never bypasses row-level security.
20. Share-link and guest tokens are stored only as SHA-256 hashes.
21. Frontend version pins are the current stable releases on the day they're installed, recorded in the lockfile. External API and model IDs are not touched in M0.
22. Node 25 is used locally. CI pins Node 24 LTS.

## 6. M0 outcome and M1 carry-over

M0 built tasks 1 to 12 with these changes. Each is listed in the M0 report.

Moved to M1, because in M0 they would be empty shells:

- **`safe-http` crate**, including the `vuln-lab` feature's `compile_error!` for release builds and a CI step proving `cargo build --release --features vuln-lab` fails.
- **Proof the clippy ban fires.** `clippy.toml` uses `allow-invalid = true`, so the `reqwest::Client` ban is silent while reqwest isn't a dependency. Once safe-http adds reqwest, add a probe (for example a `compile_fail`-style check in CI) showing a direct `reqwest::Client` outside safe-http fails clippy.
- **`db` crate** with sqlx migrations and committed `.sqlx/`.
- **Redacting tracing layer** (`authorization`, `cookie`, `api_key`, `password`, `token`). Needed as soon as M1 handles Turnstile secrets and cookies.
- **HTTPS on the vuln-lab Express fixture** (rcgen test CA, expiring and mismatched certificates on the vulnerable twin). The clean twin's HSTS header is ignored over plain HTTP, so M1's HTTPS and HSTS checks need it.
- **vuln-lab Supabase URLs** are hardcoded to ports 4103 and 4104, so they ignore `VULN_LAB_BASE_PORT`. Pass the base port into the routers.
- **`withTheme` and `withMediaQuery` adapters.** Nothing needs them yet. `withMediaQuery` arrives with the dashboard shell (M3), and theme is a MobX store passed as a prop.

Moved to M2, with Chromium's first real use:

- **Egress proxy** service, `deploy/egress-firewall.nft`, and a Chromium seccomp profile. Until then Chromium sits on an internal-only network with no route out.

Not yet verified:

- **Compose stack.** Docker isn't installed, so `deploy/docker-compose.yml`, both Dockerfiles and the Caddy CSP have never run. CLAUDE.md's `docker compose up -d` from the repo root won't find the file. The working command is `docker compose -f deploy/docker-compose.yml --env-file .env up -d --build`.
- **GitHub Actions workflow.** It has never run (no remote). `scripts/ci.sh` on a fresh local clone stands in for it.

From the M0 security review, still open:

- **Pin base images by digest** (`@sha256:`) in both Dockerfiles and Compose. This needs Docker or Renovate to resolve and maintain the digests.
- **HSTS** belongs to whoever terminates TLS. Caddy runs with `auto_https off`, so decide this with the hosting choice (open question), then add it there.
- **`x-request-id`**: the API currently accepts a client-supplied value. Overwrite it (at Caddy, or always generate one) once M1 logs and correlates request IDs.
- **Ollama runs as root** in its container (the image's default). It is isolated on its own `ai` network with only the worker. Revisit in M4 when the worker actually calls it.
- **Scheduler gate (M1/M5):** the runner must refuse every non-passive check when the domain isn't verified. A check's own `mode()` must never be the only gate.

## 7. M1 outcome and M2 carry-over

Done in M1 from the M0 carry-over: `safe-http` with the compile guard and the clippy-ban proof (`scripts/check-guards.sh`), the `db` crate with committed `.sqlx/`, the redacting log format (`crates/telemetry`), HTTPS fixtures from an rcgen test CA, and vuln-lab ports that follow `VULN_LAB_BASE_PORT`.

Changes from the plan:

- **vuln-lab opt-in is exact (host, port) pairs, not "127.0.0.1, any port"** (tightens assumption 4). Lab hosts such as `express.vuln-lab.test` resolve to 127.0.0.1 through a static DNS overlay. A raw `http://127.0.0.1` stays blocked even in lab builds.
- **Counters come from the `scans` table, not `host_daily_counters` and `ip_daily_counters`.** Counts use advisory locks per IP prefix and host inside the intake transaction. The `scanner_optouts` cache was dropped: intake and the worker each look up the TXT record.
- **A `telemetry` crate was added** for the redacting JSON log format, because api and worker share it.
- **The Quick check preset includes the `auth` family** for the passive session-cookie check that M1 lists under "cookies".
- **Presets carry `max_requests`.** Quick check gets 100, which is 60 seconds at Gentle.
- **Scan fetches tolerate invalid certificates** (`tolerate_bad_certs`), so a site with a bad certificate still gets a full report. The TLS check judges certificates on its own handshake. Clients that send credentials (Turnstile) verify normally.
- **utoipa and openapi-typescript moved out of M1** (see docs/OPEN_QUESTIONS.md).

Still open for M2:

- The egress proxy, `deploy/egress-firewall.nft` and the Chromium seccomp profile. Compose gives the worker an `outbound` network until then.
- The rest of the family E and F passive checks (see docs/OPEN_QUESTIONS.md).
- Pinning base images by digest, and HSTS at the TLS terminator (from the M0 review).
- Compose still unverified: Docker isn't installed.
- A DOCKER-USER firewall rule dropping private ranges from the worker's `outbound` bridge, as a second layer before the egress proxy (M1 review).
- Replace SSE polling with LISTEN/NOTIFY if stream load grows (streams are capped meanwhile).
- The front proxy in front of Caddy must set X-Forwarded-For. Confirm with the hosting choice.

## 8. M2 plan: deep client analysis

### New code

- **`crates/browser`** (chromiumoxide 0.9). Launches a local Chromium (tests, dev) or connects to the Compose `chromium` service over CDP. A fresh incognito context per scan. Every request goes to the egress proxy (`--proxy-server`, `--proxy-bypass-list=<-loopback>` so loopback is proxied too, WebRTC limited to proxied UDP). Crawls same-origin pages breadth-first up to the preset's pages and depth. Records requests (URL, method, type, status), script bodies (5 MB each, 20 MB per scan), cookies, localStorage and sessionStorage keys (never values), console errors and WebSocket URLs.
- **Egress proxy** in `safe-http::proxy`, with a small `egress` binary in the worker crate. HTTP forward proxy: `CONNECT host:port` and absolute-form `GET http://…`. Every connection goes through `connect_tcp`, so the proxy applies the same policy, DNS pinning and private-range refusal as safe-http. Byte caps, timeouts, and a log of refusals.
- **`crates/js-analysis`**. oxc parses each script. It pulls out string literals together with their property key, call sites (`fetch`, `axios`, `createClient`, `initializeApp`, `new OpenAI`), `dangerouslyAllowBrowser`, env-prefixed keys, endpoint paths and library version banners. It falls back to text scanning when parsing fails. Secret rules are data (`rules/secrets.toml`, 80+ providers): an aho-corasick keyword prefilter, then a regex, then an entropy check. It also decodes JWTs and parses source maps.
- **Stack fingerprints** live as data (`crates/scanner-core/fingerprints.toml`): builder, framework, host and backend, matched from headers, HTML, bundles and network hosts. Stack packs: the detected stack is stored on the scan and shown in the report. Pack-specific checks fire only when their artifacts exist.
- **Pipeline:** recon, then render (when the preset says `render = true` and a browser is configured), then analyse, then checks. Without a browser, scripts are still fetched from `<script src>` through safe-http and analysed. Only network capture and storage keys need the browser.

### Checks (passive)

| Id | Catalog row |
| --- | --- |
| `secrets.client_secrets` | A: secret keys in HTML and JS (80+ rules) |
| `secrets.supabase_service_role` | A: JWT with `role: service_role` |
| `secrets.public_env_prefix` | A: secret-looking values behind `VITE_`, `NEXT_PUBLIC_`, `EXPO_PUBLIC_`, `REACT_APP_` |
| `secrets.source_maps` | A: public source maps (high if they contain secrets) |
| `secrets.storage_tokens` | A: auth tokens in localStorage or sessionStorage (needs the browser) |
| `secrets.tokens_in_urls` | A: tokens or personal data in URLs |
| `llm.browser_llm_calls` | A: `dangerouslyAllowBrowser`, or page requests to LLM API hosts |
| `llm.vector_db_credentials` | D: Pinecone, Qdrant, Chroma keys and URLs in the bundle |
| `backend.supabase_detected`, `backend.firebase_detected` | B: config extracted (info) |
| `backend.supabase_auth_settings` | B: `/auth/v1/settings`, sign-up open with email confirmation off |
| `infra.vulnerable_libraries` | F: framework and library versions checked against OSV.dev (`/v1/querybatch`), so it covers the critical framework flaws too |

### Fixtures

Three new fixture apps, each with a clean twin, so five apps have known stacks: Next.js on Vercel (v0 shape), a Firebase app, and a FastAPI chatbot. The Vite + Supabase app gains a Lovable marker, a localStorage token, and a page that calls `fetch('http://169.254.169.254')`. A fake OSV server on a lab host answers `querybatch`.

### Deferred, with reasons

- DOM XSS sinks in bundles. Every React bundle has `innerHTML` in react-dom, so this needs taint tracking to stay under the 5% false-positive bar. Moved to M5 alongside reflected XSS.
- GraphQL introspection, public Swagger docs, admin panels and subdomain takeover. These are passive but not in the M2 list. Kept in docs/OPEN_QUESTIONS.md.
- Fix prompts that use each stack's own wording. They arrive with the AI engine in M4.

### Defaults for open choices

1. Quick check stays on static fetches: scripts come from `<script src>` through safe-http. Rendering belongs to the new `vibe-audit` preset (`render = true`, 25 pages, depth 3, `max_mode = "active_safe"`, forced to passive when unverified). Guests can't pick it until accounts exist (M3), so tests and the lab worker use it.
2. OSV.dev receives only package names and versions, never the target URL.
3. Compose, the nft rules and the seccomp profile are written but stay unverified until Docker is installed.

### Revisions after plan review

- **Browser requests share the scan's pacer and budget.** CDP `Fetch.enable` pauses every request. The worker waits on the scan's pacer, then continues the request, or fails it once the budget is spent. The egress proxy stays underneath as the SSRF floor.
- **SSRF proof uses a canary.** The fixture page fetches both `169.254.169.254` and a canary listener on 127.0.0.1. The test asserts that the canary got zero connections and that the proxy logged a refusal for both.
- **Public-by-design values never count as secrets:** Supabase JWTs whose decoded role is `anon`, Firebase web config `apiKey`, and publishable keys (`pk_*`). Each secret value is reported once, by the most specific check: service_role, then a provider rule, then the env prefix. A source map gets its own finding, raised to high when it holds secrets, and doesn't repeat the secret.
- **Chromium flags** also disable background networking, component updates and QUIC. The chromiumoxide `fetcher` feature stays off.
- **CI** points `SEALANT_CHROMIUM` at Playwright's headless shell. Browser tests fail rather than skip when it's missing.
- **External shapes** (OSV, GoTrue settings, CDP Fetch, chromiumoxide, oxc) are read from their docs and linked in comments. Secret rules are ported from gitleaks' config, and linked.
- **Also in scope:** a `scans.stack` jsonb migration, the stack line and new evidence in the report UI, and a CHECKS.md row for each check with the fixture it fires on and the clean twin it stays quiet on.

## 9. M2 outcome and M3 carry-over

Built as planned in section 8 and its revisions, with these changes:

- **`secrets.browser_llm_calls` is in family A (Secrets), not D.** The catalog lists it under A, and putting it in D would leave it out of Quick check.
- **Chromium's DevTools address is looked up by our own code.** chromiumoxide fetches `/json/version` with its own HTTP client, outside safe-http. The `browser` crate makes that one internal request itself over plain TCP, like a database connection. Target traffic never takes that path.
- **One profile directory per Chromium launch.** chromiumoxide shares one directory by default, so two browsers collided (found when CI ran full Chromium).
- **No custom seccomp profile.** Chromium runs under Docker's default seccomp profile plus `no-new-privileges`, dropped capabilities and a read-only root. A tuned profile has to be derived and tested with Docker. Docker isn't installed here, so it stays open rather than being guessed.
- **Google API keys (`AIza…`) are treated as public.** Firebase and Maps ship them to every browser by design. Restricting them is a console setting we can't see from outside.

Security review (M2): one critical, three high, three medium and four low findings were fixed. They are listed in CHANGELOG.md, each with a test. Still open from it:

- **Secret fingerprints are unsalted SHA-256.** They should become an HMAC with a server key once the `crypto` crate exists (M4). Fingerprints are never sent to the browser.
- **One Chromium serves all scans.** A renderer exploit would reach other scans' contexts, because the image runs with `--no-sandbox`. Consider one browser per scan, or a seccomp profile that allows Chromium's sandbox, before M5 brings test-account sessions.
- **chromiumoxide reads CDP messages without a size limit.** Our own reads are bounded. An unbounded event (for example, a huge data: URL) is limited only by the container's memory limit.
- **WebSockets opened from inside a worker** are counted and end the crawl, but a burst can land before the page closes.

Still open for M3 and later:

- The Chromium seccomp profile, the nft rules and the Compose stack still need a Docker host to verify. Base images are still unpinned by digest.
- DOM XSS sinks in bundles (moves to M5 with reflected XSS). GraphQL introspection, Swagger docs, admin panels and subdomain takeover (docs/OPEN_QUESTIONS.md).
- Router paths found in bundles are collected but not yet fed back into the crawl. Rendered crawls follow links and sitemap pages.
- Guests can't pick the Vibe-coded app audit until accounts exist (M3). Guest Quick check analyses scripts without rendering.

## 10. M3 plan: accounts, workspaces, verification, dashboard shell

### Decisions

- **Email: Resend** (user's choice). `POST https://api.resend.com/emails`, Bearer key, a required `User-Agent`, `Idempotency-Key`, through safe-http. Without `RESEND_API_KEY`, mail goes to an `outbox` table instead. Development and tests read the outbox, never the network.
- **Sessions are our own table, not tower-sessions.** An opaque 256-bit token sits in the `__Host-sealant_session` cookie (HttpOnly, Secure, SameSite=Lax); the database stores only its SHA-256. Sessions expire after 30 days, or 14 days idle. Each session can be listed and revoked by id. A new session is issued at login and at 2FA completion. When a user's role changes, that user's other sessions are revoked.
- **CSRF:** the existing Origin check, plus a per-session token. `GET /api/me` returns it, and every signed-in state change must send it as `X-CSRF-Token`.
- **Passwords:** Argon2id (19 MiB, 2 iterations, 1 lane). New passwords are checked against Have I Been Pwned's range API, sending only the first 5 characters of the SHA-1 hash, with `Add-Padding: true`, through safe-http. If HIBP can't be reached, the password is accepted and the failure is logged.
- **Email links:** one-time tokens for verifying an address, magic links and invites. 15 minutes for magic links, 24 hours for verify links, 7 days for invites. Stored hashed and single-use.
- **OAuth:** GitHub and Google with `state` and S256 PKCE. Google also gets a `nonce`, which we check, along with `aud`, `iss` and `exp` in the ID token. That ID token comes straight from Google's token endpoint over TLS with our client secret, as Google's OIDC guide describes. Accounts are keyed on (provider, subject). An existing account is linked by email only when the provider says the email is verified and so does our account. Endpoint URLs can be overridden in debug builds so tests can use a fake provider. Each provider's sign-in button appears only when its keys are in `.env`.
- **TOTP** (totp-rs, RFC 6238, 30 s, 6 digits, ±1 step). The secret is encrypted with XChaCha20-Poly1305 under `SEALANT_MASTER_KEY`, in a new small `crypto` crate that M4 extends to envelope encryption. When TOTP is on, login gives a session that can only finish 2FA until it does. Recovery codes come later (open question).
- **Workspaces:** each sign-up gets a personal workspace. Team workspaces have Owner, Admin, Member and Viewer roles. Invites go by email to a verified address. The last owner can't leave or be demoted. When `require_owner_2fa` is on, owners without TOTP get "Turn on two-factor authentication to open this workspace".
- **Row-level security:** tenant tables (`workspaces`, `memberships`, `scans`, `findings`, `scan_events`, `finding_tracks`, `domains`, `invitations`, `audit_log`) get `ENABLE` and `FORCE ROW LEVEL SECURITY`.
  - The API keeps two pools. The **app pool** runs `SET ROLE sealant_app` (no BYPASSRLS) on every connection. Each request runs in a transaction that sets `app.user_id`, `app.workspace_ids` and `app.guest_session_id` with `set_config(..., true)`.
  - The **system pool** is only for auth tables (`users`, `sessions`, `oauth_identities`, `email_tokens`, `outbox`), guest sessions and the shared per-host intake counters. Those tables aren't tenant data.
  - The worker uses `sealant_worker` (BYPASSRLS) and touches only the scan or job it locked.
  - A test runs a deliberately unscoped query through the app pool and expects to see only its own rows.
- **Guest claim:** sign-up, login and OAuth sign-in with a guest cookie run one transaction. It moves that session's scans into the personal workspace, sets `expires_at` to 30 days, marks the guest session claimed and clears the cookie.
- **Domain verification:** a domain gets a 128-bit token. The three methods are TXT `sealant-verify=<token>` (covers subdomains), `/.well-known/sealant-verify.txt`, or `<meta name="sealant-verify">` on the home page.
  - The API never contacts target sites. "Check now" enqueues a `verify` job for the worker, which reports the result.
  - Intake marks a scan verified when its host, or a parent with a verified TXT record, is verified.
  - The worker re-checks the token at the start of every verified scan. If it's gone, the scan drops to passive, the domain is marked unverified, and the report says why.
- **Redaction:** unverified scans stay as in M2. Verified scans add the exposed file's first lines with every value masked (`KEY=[masked]`). Secret values are never stored in any case.
- **Audit log:** sign-in (success and failure), sign-out, password, TOTP and email changes, session revokes, workspace create and rename, member invite, join, role change and removal, the 2FA requirement, domain add, verify and loss, and verified scan starts. IP prefix and metadata only, never secrets.
- **Limits:** in-memory per-IP and per-email limiters on login, sign-up, magic link and TOTP, with backoff. Signed-in free workspaces get 20 scans a day. The shared per-host limits stay.
- **Dashboard shell (class components):** pages for sign in, sign up, magic link, check email and 2FA. Then `/app` (overview), `/app/scans`, `/app/scans/:id`, `/app/sites` (domains and the verification wizard), and `/app/settings` (profile, security, sessions, workspace members and 2FA requirement, audit log). A workspace switcher sits in the Rail. `withMediaQuery` arrives for phone layouts.

### Build order

1. Migrations: auth tables, workspaces, memberships, invitations, domains, audit_log, `scans.workspace_id`, roles and policies, outbox, email_tokens. Then the `crypto` crate.
2. Auth core: sessions, CSRF, password sign-up, login and logout, email verification, magic link, HIBP, mailer, limiters.
3. TOTP and the 2FA gate. Then OAuth with a fake-provider test.
4. Workspaces, members, invites, roles, `require_owner_2fa`.
5. The tenant transaction and app pool: move every scan route onto it. Then the IDOR suite and the RLS bypass test.
6. Guest claim.
7. Domains: verify jobs in the worker, the re-check before verified scans, verified redaction. Tests for each method against a vuln-lab fixture whose token the test sets.
8. Audit log, then the frontend shell and pages, then e2e (sign up claims a guest scan, verify a lab domain, enrol TOTP).
9. Docs, security review, report.

### Checklist mapping

| Item | Proven by |
| --- | --- |
| Guest scans move into the new account | API test and e2e |
| IDOR suite | API tests: user B gets 404 on every `:id` route for user A's scan, domain, finding and workspace; the RLS bypass test |
| Each verification method works and is re-checked | worker tests for TXT, file and meta; a test that removes the token mid-flight |
| 2FA required for owners | API test and e2e |

### Revisions after plan review

- **Shared limits count every row.** The per-host limits (20 unverified scans a day, 3 at once) and the guest per-IP limit run on the system pool as `sealant_system` (BYPASSRLS), never through the app pool. Under `FORCE ROW LEVEL SECURITY` only superusers and BYPASSRLS roles skip policies, and the dev superuser would hide this. The verification lookup at intake uses an explicit `workspace_id = $ws`.
  - Tests: two users together hit the per-host limit; a second guest from the same IP is refused; workspace B's scan of a host only A verified stays unverified.
- **Scope to one workspace per request.** `app.workspace_ids` holds only the workspace the route acts on. For `/workspaces/:ws/...`, membership and role are checked and SQL still filters on `workspace_id`. For `/api/scans/:id`, the scan's workspace is looked up first, then the caller's role in it. The IDOR suite adds a user who is Admin in X and Viewer in Y.
- **One 2FA gate for every sign-in path:** password, magic link, GitHub, Google, invite acceptance and email verification. A session that hasn't finished 2FA is refused everywhere except `/api/auth/totp/verify` and logout. TOTP gets 5 attempts per session, and a used time step can't be reused. **Recovery codes are in M3:** 10 single-use codes, Argon2-hashed, shown once.
- **Whoever proves the address wins.** A verified OAuth sign-in, or verifying an email, clears a competing unverified account's password and sessions before linking. Invites need the signed-in user's verified email to match. Sign-up, magic link and password reset answer the same whether or not the address exists. Unknown-user logins still run Argon2 against a dummy hash.
- **RLS mechanics:**
  - Policies read `nullif(current_setting('app.workspace_ids', true), '')` and deny on NULL.
  - Roles are created with `IF NOT EXISTS`, and default privileges are granted to `sealant_app`, sequences included.
  - `findings`, `scan_events` and `finding_tracks` are scoped through their parent scan.
  - SSE opens a short tenant transaction per poll.
  - Each of these has a test, including a reused connection without the setting.
- **Domain verification:**
  - File and meta checks use a certificate-checking client and refuse redirects to another host.
  - Only TXT covers subdomains. Re-checks use the method the domain was verified with.
  - "Check now" is limited per domain.
  - Free workspaces get 1 verified domain (docs/PLANS.md).
- **Test-only code** (the outbox reader route, OAuth endpoint overrides) sits behind the `vuln-lab` feature, and `scripts/check-guards.sh` proves release builds lack it. OAuth, Resend and HIBP use a strict client that checks certificates.
- **Tokens stay out of URLs and logs.**
  - Magic-link, verify and invite tokens travel in the URL fragment, which the page POSTs.
  - The redaction list adds `code`, `code_verifier`, `client_secret`, `state`, `totp`, `recovery_code` and `token`.
  - OAuth `state`, the PKCE verifier and the nonce are bound to the browser by a short-lived `__Host-` cookie holding a hash.
  - Resend tracking is off.
- **Plan limits from docs/PLANS.md:** Free gets 15 scans a month, 1 verified domain, Quick check plus the Vibe-coded audit, and 30 days of history.
- **TOTP secrets** are encrypted with the user id as associated data.

## 11. M3 outcome and M4 carry-over

Built as planned in section 10 and its revisions, with these changes:

- **Sign-up creates the account on the emailed link,** with the password hash carried in the one-time token. Accounts never exist with an unverified email, so there is no unverified account for anyone to take over. The "whoever proves the address wins" rule reduces to: OAuth links to an existing account only when the provider says the email is verified.
- **Own sessions table instead of tower-sessions,** for revocable, listable sessions and the 2FA-pending state (decided in section 10).
- **Two non-superuser login roles** (`sealant_app` for tenant data under RLS, `sealant_system` with BYPASSRLS). The API and the worker log in as them and check that at startup. A one-shot `api migrate` step holds the owner's credential, runs migrations, and sets the roles' passwords. The first design used `SET ROLE` from one superuser login, which the security review showed any statement could undo.
- **Email links are bound to the browser that requested them.** A link opened elsewhere needs a "Sign in as x@…?" confirmation, never claims guest scans, and never uses a sign-up password typed in another browser (security review).
- **Finding status changes** (fixed, accepted risk, false positive) and `finding_tracks` move to M7, with monitoring and scan comparison, where they're first needed.
- **No QR code for TOTP setup yet:** the setup key and an `otpauth://` link. A QR renderer is a small addition later.
- **Adding a domain checks only that the name is valid.** Only the worker's checks fetch anything, through safe-http.

Still open for M4 and later:

- Real Resend sending needs `RESEND_API_KEY` and a verified sending domain (turn click tracking off). GitHub and Google need OAuth apps registered with the callback URLs in `.env.example`. None of these can be tested here without the user's accounts.
- HMAC secret fingerprints and envelope encryption with per-workspace keys (M4, building on `crates/crypto`).
- Compose is still unverified (no Docker here), including the new `migrate` service.
- From the M3 review, not yet done:
  - Re-authentication before setting a password or changing 2FA, and emails when those change or an OAuth identity is linked.
  - Re-checking membership on each SSE poll (a removed member can keep a live view open for up to 11 minutes).
  - Deleting the previous session row at sign-in.
  - A dedicated `_sealant-verify` DNS label and refusing public-suffix hosts.

## 12. M4 plan: AI engine

**Crate `crates/ai`** (no database access; the worker and API wire it up):

- `LlmProvider` with `list_models` and `complete`. Backends: Anthropic Messages, OpenAI Chat Completions (first-party flavour: `developer` role, `max_completion_tokens`; compatible flavour for OpenRouter, Groq, Mistral, LM Studio and others: `system`, `max_tokens`), Gemini `generateContent`, Ollama `/api/chat`. Every request goes through a strict (certificate-checking) safe-http client with a per-request timeout (new `Request::timeout`, capped at 300 s). Custom base URLs pass the normal SSRF policy, so private addresses are refused.
- A self-hosted Ollama is reached by its own client with one operator-configured `host:port` exception (`OLLAMA_URL`); no user-supplied URL ever gets it.
- Prompts in `crates/ai/prompts/<task>.v<N>.md`, schemas in `crates/ai/schemas/<task>.v<N>.json`. Schemas use one subset that Anthropic, OpenAI strict mode, Gemini and Ollama all accept (every object closed, every property required, nullable via `["x","null"]`, no length or numeric constraints, no recursion). A small in-crate validator checks exactly that subset; a test fails if any schema uses another keyword. Length caps are enforced in code after validation.
- Redaction before any model sees data: secret-shaped values masked, cookie and auth headers stripped, emails and phone numbers masked, excerpts capped. `secret_fingerprint` is never sent.
- Fence: scanned content goes in `<untrusted-XXXX>` with a random 128-bit boundary per request (regenerated if it appears in the content). The system prompt says fenced text is data. No tools. Output validated; one retry with the validation error; then the fallback model; then templates.
- Outputs that echo the injection canary marker are rejected. The AI can never change a finding: outputs are stored apart from findings, and triage can only flag "likely false positive" for a person to confirm.
- Tasks: `triage` (one call per scan), `explain`, `fix`, `fix_prompts` (one call each per check, not per finding: findings of one check share text; top 12 checks by severity), `summary`, `attack_paths` (one call each), `ask` (on demand). Rule-based templates cover every task when AI is off or fails, so fix prompt tabs always exist.
- Costs: token usage for every call; cost estimated from `prices.toml`, which lists only models with documented prices (source URLs in the file). Unknown models show tokens only. A per-scan token budget (default 300k) stops new calls once spent.

**Pipeline:** the deterministic report is saved first. Then an `ai` job (`jobs.kind = 'ai'`) runs the tasks, writing `ai_outputs` and `ai_usage` and moving `scans.ai_status` through queued, running, `waiting_local`, done or off. A scan with AI off finishes exactly as before.

**Routing:** per-workspace settings choose a primary and fallback route (provider key + model) per task, and a "Keep scan data off cloud AI" switch that allows only Ollama or rules. Sources, in order of the defaults: the workspace's own keys, the self-hosted Ollama server, platform keys (only when the operator sets `SEALANT_PLATFORM_AI=on`; plans and credits are M6), else rules only. Guests get rules only, plus browser Ollama on request.

**BYOK:** per-workspace data key (32 random bytes) sealed by the master key with the workspace id as associated data; each API key sealed by the data key with workspace id + key id. The UI shows the last four characters, a "Test connection" (lists models) and an optional monthly cap checked against `ai_usage` before each call.

**Ollama browser bridge:** with the bridge route, the worker writes each completion request to `ai_requests` and waits. The open report tab (holder, not viewers) polls pending requests, runs them against `http://localhost:11434/api/chat` and posts the raw reply. Results are single-use per request id, size-capped and validated by the worker like any provider's. The page shows `OLLAMA_ORIGINS` setup and "Waiting for your local model".

**Tests and evals:** contract tests per provider against a local fake server replaying responses written from each provider's docs (the request shape is asserted too); a live smoke test per provider behind `SEALANT_LIVE_AI=1`; an injection canary fixture and a test that a model obeying the injection changes no finding, severity, score or grade; `cargo run -p ai --bin evals` runs 50 golden findings for schema-valid rate and key facts, and a fix harness. The harness applies each generated fix to a config-driven static-host fixture (`_headers`, `_redirects`, files) and re-runs the check. The 10 findings are the five header checks, `web.hsts`, `web.cors`, `secrets.exposed_files`, `secrets.source_maps` and `infra.security_txt`: the passive findings a default static deploy from an AI builder trips. They were chosen by reasoning, not production data.

## 13. M4 outcome and M5 carry-over

Built as planned in section 12, with these changes:

- **No `stream` on `LlmProvider` yet.** Ask uses one non-streamed call within a 120 s route limit. Streaming is in docs/OPEN_QUESTIONS.md.
- **JSON Schema validation is in-house** (`crates/ai/src/schema.rs`) for the one subset every provider accepts. The `jsonschema` crate pulls in about 30 dependencies, one under MIT-0, which isn't on the cargo-deny allow-list.
- **Two keys instead of one:**
  - `SEALANT_MASTER_KEY` (accounts, API only).
  - `SEALANT_AI_KEK`, which wraps the per-workspace data keys for AI keys (API and worker).

  The worker parses hostile sites, so it never gets the account key (security review).
- **Spending control:** every call reserves its worst-case cost before it's sent, under a per-key lock, and a capped key can only use models with a known price. Platform AI has a per-workspace monthly token budget until M6 credits.
- **Guests:** rules-only text, or their own Ollama through the browser. The one-scan pasted key is deferred (docs/OPEN_QUESTIONS.md).
- **Per-check AI text:** findings of one check share their AI text, and the 12 worst checks get AI. This keeps a pass around 40 calls.

Still open for M5 and later:

- **Default-model evals:** the "≥98% schema-valid on default models" item needs an Anthropic key in `.env`. Then run `EVAL_PROVIDER=anthropic EVAL_MODEL=claude-sonnet-5-5 cargo run -p ai-evals --bin evals`, and the same for `claude-haiku-5-5`. The harness was run against a local Ollama model instead.
- **Fix eval:** the "fixes stop their checks firing" item likewise needs a real model run. The harness is proven by reference fixes in CI.
- **Gemini:** the `models.list` wrapper is still `TODO(docs)` in `crates/ai/src/providers.rs`.
- **Prices:** OpenAI and Gemini prices aren't in `crates/ai/prices.toml`, so capped keys there are refused until they are added from each provider's pricing page.
