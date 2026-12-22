# Changelog

## M3. Accounts, workspaces, verification, dashboard shell (unreleased)

### Added
- **Accounts**
  - Sign-up by email and password. The account is created only when the address owner clicks the emailed link, so nobody else can choose its password.
  - Magic links, sign-in with GitHub and Google (state, S256 PKCE, a nonce for Google, all bound to the browser by a sealed `__Host-` cookie), sign-out, and password changes that sign out other sessions.
  - Argon2id (19 MiB, 2 iterations, 1 lane) and a Have I Been Pwned range check that sends a 5-character hash prefix with padding.
  - Sign-up and magic links answer the same whether or not an address has an account, and unknown-address logins run Argon2 against a dummy hash.
- **Sessions**
  - Our own table (not tower-sessions): an opaque 256-bit `__Host-` cookie with only its SHA-256 stored, 30-day and 14-day-idle expiry, and a listing where each session can be signed out.
  - A per-session CSRF token on every signed-in write, on top of the Origin check.
- **Two-factor authentication**
  - TOTP (RFC 6238) with the secret sealed under `SEALANT_MASTER_KEY` (XChaCha20-Poly1305, user id as associated data).
  - 10 single-use recovery codes. A code's time step can't be reused, and a pending session gets 5 attempts.
  - Password, magic link and OAuth sign-ins all pass the same gate, and a pending session can do nothing but finish 2FA or sign out.
- **Workspaces**
  - Personal and team workspaces with Owner, Admin, Member and Viewer roles. Email invites must be accepted by the invited address.
  - The last owner can't leave or be demoted, and a role change ends the member's sessions.
  - `require_owner_2fa` locks owners without TOTP out of the workspace and can only be turned on when every owner has 2FA.
- **Row-level security**
  - Every tenant table has `ENABLE` and `FORCE ROW LEVEL SECURITY`.
  - The API's app pool runs as `sealant_app`, scoped per request to one workspace or one guest session. Auth tables, shared limits and the worker use `sealant_system`, which has BYPASSRLS, and always name the owner in SQL.
  - The shared per-host and per-IP limits still count every scan.
- **Guest scans move into the account** at the first full sign-in in the same browser, and switch to Free-plan history (30 days).
- **Domain verification**
  - DNS TXT `sealant-verify=<token>` (also covers subdomains), `/.well-known/sealant-verify.txt`, or a `<meta name="sealant-verify">` tag.
  - The worker does the checking ("Check now" queues a job, limited to once a minute), with a certificate-checking client. A redirect to another host never verifies.
  - The token is re-checked before every verified scan. If it's gone, the domain loses verification and the scan runs passive, saying why.
  - Free gets 1 verified domain and 15 scans a month (docs/PLANS.md).
- **Redaction:** verified scans list the variable names in an exposed `.env`, never the values.
- **Audit log:** sign-ins (including failures), sign-outs, password and 2FA changes, session revokes, workspace and member changes, domain verification and loss, and verified scan starts.
- **Mail:** Resend, plain text only, with `Idempotency-Key`. Without a key, mail goes to an outbox table. A `vuln-lab`-only `/api/dev/outbox` route lets e2e tests read it, and `scripts/check-guards.sh` proves release builds don't have that route.
- **Dashboard shell:**
  - Pages for sign in, sign up, email links, 2FA and invites.
  - `/app` overview with a new-scan form, a scans list, the report inside the shell, and Sites with the verification wizard.
  - Settings for password, 2FA with recovery codes, sessions and activity, members, invites, the owner 2FA requirement, the audit log and new team workspaces.
  - A workspace switcher, and `withMediaQuery` for phone layouts.
  - Guest reports gain a "Save this report" bar.
### Fixed from the M3 security review
- **High: email links could sign a victim into someone else's account and hand over their guest scans (login CSRF).**
  - Links are now bound to the browser that asked for them by a `__Host-sealant_link` cookie hash.
  - A link opened anywhere else answers "Sign in as x@…?" and waits for confirmation.
  - Even after confirmation, such a link never claims guest scans and never uses a password.
- **High: a rival sign-up could set an account's password.**
  - A sign-up link opened in another browser creates the account without the submitted password.
  - Using one sign-up link cancels every other pending sign-up link for that address.
- **Medium: the services ran as the database superuser, so row-level security could be undone.**
  - `sealant_app` and `sealant_system` are now non-superuser login roles. The API and the worker connect as them and check that at startup.
  - Only a one-shot `api migrate` step (a Compose `migrate` service) holds the owner's credential and sets the roles' passwords.
- **Medium: the meta-tag check matched anywhere in the page.** It now parses the HTML and accepts exactly one `<meta name="sealant-verify">` that is a direct child of `<head>`. Comments, scripts, templates, JSON and body content never count.
- **Medium: verification fell back to plain http.** It is now https-only in production.
- **Medium: the 1-verified-domain limit could be raced.**
  - It is enforced when the worker records the result, under a per-workspace lock.
  - A unique index allows one waiting check per domain.
- **Medium: production could silently store live sign-in links.** Release builds refuse to start without `RESEND_API_KEY`; the outbox exists in debug builds only.
- **Low: sign-up timing leaked whether an address exists, and Argon2 ran on the async threads.**
  - Both sign-up branches now hash.
  - All password hashing runs on the blocking pool.
- **Low: anyone could lock an address out of sign-in.**
  - Limits are keyed by address and network, and only failed passwords count.
  - The limiter's key map is bounded.
- **Low: workspace names could carry phishing text into invite emails.**
  - Names must be plain words: no control characters, links or markup.
  - The invite email labels the name as chosen by members.
  - Each workspace can send 50 invites a day and hold 20 domains.
- **Hardening:**
  - Sessions waiting for 2FA expire after 10 minutes.
  - Verification first honours `sealant-optout`.
  - `Debug` output of users and sessions redacts hashes, secrets and CSRF tokens.
  - The app role lost its unneeded audit-log grant.
  - A test asserts that every table the app role can reach forces row-level security.

- **Tests:** 39 API tests (including an IDOR suite, a row-level-security bypass test, shared limits, verification scope, the 2FA gate, owner 2FA and OAuth against a fake GitHub), 6 worker tests (each verification method, redirect refusal, hidden meta tags, https-only, re-check and downgrade) and 3 new e2e flows (guest claim, TOTP sign-in, verifying a lab domain).

## M2. Deep client analysis (unreleased)

### Added
- Egress proxy (`safe_http::proxy`, `egress` binary). Chromium can reach the internet only through it. Every CONNECT and plain-HTTP request goes through `connect_tcp`, so Chromium gets safe-http's rules: allowed ports, our own DNS, private ranges refused, and the address checked is the address connected to. Refusals are logged.
- `browser` crate (chromiumoxide 0.9). Each scan gets a fresh browser context, and every request goes through the proxy, loopback included. CDP `Fetch.requestPaused` holds each request until the scan's pacer allows it, so browser traffic shares the Gentle rate and the request budget. It crawls same-origin pages breadth-first and records requests, script bodies, storage key names (values never leave the browser), cookie names, console errors and WebSockets.
- `js-analysis` crate. oxc parses scripts into string literals with their property or variable names, plus `dangerouslyAllowBrowser` (including the minified `!0`), and falls back to text patterns when parsing fails. It also decodes JWTs, parses source maps, finds endpoints and router paths, and reads version banners.
- 198 secret rules for 122 providers. 196 are ported by script from gitleaks (MIT, commit pinned in the file header); Resend and Google service accounts are our own. An aho-corasick keyword prefilter, lazily compiled regexes and an entropy floor.
- Stack fingerprints as data (`crates/scanner-core/fingerprints.toml`) and stack packs. The detected stack is stored on the scan and shown in the report.
- 12 passive checks: `secrets.client_secrets`, `secrets.supabase_service_role`, `secrets.public_env_prefix`, `secrets.source_maps`, `secrets.storage_tokens`, `secrets.tokens_in_urls`, `secrets.browser_llm_calls`, `llm.vector_db_credentials`, `backend.supabase_detected`, `backend.supabase_auth_settings`, `backend.firebase_detected`, and `infra.vulnerable_libraries` (OSV.dev).
- `vibe-audit` preset: render on, 25 pages, depth 3, passive until M5. Quick check stays on static script fetches.
- vuln-lab: Next.js on Vercel, Firebase and FastAPI chatbot apps, each with a clean twin, plus a fake OSV.dev. The Vite + Supabase app gains a Lovable marker, a stored token, tokens in URLs, open sign-up, and a page that tries cloud metadata.
- Migration `0002_stack.sql`. The report shows "Built with … · checked with the … pack", and the live view has a Scripts stage.
- Compose: an `egress` service on `scan` + `outbound`, and Chromium on `scan` only, with proxy flags. `deploy/egress-firewall.nft` drops private ranges from the outbound bridge.
- A warn log for any check that runs longer than 5 seconds.

### Security
- Public-by-design values (anon JWTs, `pk_*`, Google browser keys, names such as `PUBLISHABLE`) never count as secrets. Each secret value is reported once, by the most specific check. Findings carry only `sha256:<hex> <first4>…<last4>`. Tests assert that no secret or JWT reaches titles, locations or evidence.
- Each Chromium launch gets its own profile directory, removed on drop. chromiumoxide's default shared directory made two browsers collide.
- A remote Chromium's DevTools address is looked up by our own code, so chromiumoxide's built-in HTTP client is never used.

### Fixed from the M2 security review
- **Critical: deeply nested JavaScript could abort the worker.** oxc recurses without a limit, and an 8 KB script of nested brackets overflowed the stack, which kills the process. A linear pre-check now sends deep nesting and long operator chains to the text fallback, and oxc runs on its own 64 MB-stack thread. Tested with 200,000 levels of brackets, arrows, ternaries, `+` and `!`.
- **High: hostile bundles made analysis quadratic.** There is now one line index per text, hash-set dedupe, and a lookup table for secret keys. Caps apply at each level: 200 hits per text and per scan, 50,000 literals per script, 60 scripts per scan, 50 versions, and 50 findings per check. Analysis runs on the blocking pool with a 60-second deadline.
- **High: the rendered crawl could follow a redirect or script navigation to another site,** which bypassed opt-outs and attributed another site's findings to the target. Off-site documents are refused at the Fetch gate, off-site final URLs are dropped, and only first-party scripts are analysed.
- **High: some browser traffic wasn't paced.** Service workers and shared workers are disabled before any page script runs. Site isolation is off, so cross-site frames stay under the page's gate. WebSockets are capped at 5 per document and each one costs budget, and the page is closed when the cap or the budget is hit. Tests show that dedicated workers' requests go through the gate.
- **Medium: memory.** Script bodies are skipped above 5 MB before they cross CDP, the DOM is read through `outerHTML.slice` (2 M characters), and URLs and console lines are capped at 2 KB.
- **Medium: the Supabase settings call** only goes to `https://<ref>.supabase.co` when the anon key's `ref` matches, or to the target's own site.
- **Low:** the egress proxy forwards one request per plain-HTTP connection (no reuse toward another host), refuses chunked and oversized bodies, keeps IPv6 brackets, and times out slow request heads. Connections are capped at 256. Source-map evidence drops query strings. Masks show 4+4 characters only for values of 32+ characters, and 2+2 from 16. Version strings sent to OSV.dev are length-bounded.
- **Hardening:** the worker relaunches a dead Chromium. Release builds warn when Chromium runs inside the worker. The Compose Chromium flags match local launches. The nft rules gain an `input` chain and the remaining special ranges.

## M1. Paste a URL, get a passive report (unreleased)

### Added
- `safe-http`: http and https only, on ports 80, 443, 8080 and 8443. It runs our own DNS resolution through hickory, and every answer is checked against private and reserved ranges inside reqwest's resolver hook, so there is no rebinding window. IP literals are checked before connecting. Redirects are followed by hand and re-checked at each hop, 5 at most. Caps are 10 s to connect, 30 s total, and a body cap per request. Proxies are off and retries are off.
- The full SSRF list from the threat model, in unit tests (`policy.rs`), integration tests (`tests/ssrf.rs`: redirects to every listed address, DNS rebinding, mixed DNS answers) and API tests (`POST /api/scans` refusals).
- `scripts/check-guards.sh` proves that a release build with `vuln-lab` fails to compile and that clippy rejects a direct `reqwest::Client`.
- Postgres job queue (`FOR UPDATE SKIP LOCKED`, stale-lock reclaim) and the worker. The worker runs scans concurrently with a per-scan cancel that takes effect within 0.5 s and a 10-minute hard stop.
- The scheduler gate refuses every non-passive check on an unverified domain, whatever the preset says. Unverified scans always run at Gentle (2 requests a second, 1 at a time) with a request budget.
- Recon: home page, robots.txt, sitemap.xml, security.txt, and up to 5 same-origin pages.
- 18 passive checks across families A, C, E and F (see the "Implemented checks" table in docs/CHECKS.md).
- The Quick check preset as TOML, a rule-based summary, the ship-readiness score and grade.
- Guest mode: Turnstile, then an HttpOnly, Secure, SameSite=Lax 24-hour cookie (only its hash is stored). 3 scans a day per session and per IP (/64 for IPv6). Shared per-host limits: 20 unverified scans a day and 3 at once. DNS TXT `sealant-optout` is honoured. Guest reports are deleted after 24 hours.
- API: `/api/config`, `/api/presets`, `/api/guest/session`, `/api/scans`, `/api/scans/{id}`, `/api/scans/{id}/events` (SSE, resumes from Last-Event-ID) and `/api/scans/{id}/cancel`. Writes require the app's own Origin. X-Forwarded-For is trusted only from the configured proxy.
- Redacting JSON logs: fields named like authorization, cookie, api_key, password, token or secret are replaced.
- Web: landing hero with a working URL field and Turnstile, a live scan view (stages, findings dropping in, raw log, Cancel) and a report view (grade, score, summary, severity filters, finding details with evidence as text and CWE and OWASP references).
- vuln-lab: a library and binary with HTTPS from an rcgen test CA, lab DNS records, and an Express fixture with every planted flaw listed in its module docs.
- `scripts/dev-db.sh` (project-local Postgres 18 on 127.0.0.1:54329) and `scripts/e2e-backend.sh`.

### Changed
- The worker gets an `outbound` network in Compose until the M2 egress proxy. Caddy has a fixed address, and the API trusts only its X-Forwarded-For. The Caddy CSP allows Turnstile.
- CI runs Postgres as a service, checks that `.sqlx/` is current, and runs clippy with and without the lab features.

### Security (from the M1 review)
- Verbose-error evidence keeps only the matched signature, up to 200 characters. Debug pages often print environment variables further down.
- A scan whose home page redirects to a different host stops and asks you to scan that host directly. Opt-outs and per-host limits can't be dodged through a redirect. An opt-out TXT on a parent domain covers its subdomains.
- Jobs whose worker died are retried at most 3 times, then failed.
- Advisory locks now include the guest, in a fixed order, so one guest can't race past the daily limit from two addresses.
- Live streams are capped at 2 per guest and 200 overall.
- The API reads only the literal last X-Forwarded-For entry. Caddy trusts only the host-side front proxy and forwards exactly one resolved client address.
- `connect_tcp` uses only the parsed and checked host and port.
- IPv6 counts as public only inside 2000::/3.
- Finding titles and locations are capped at 512 bytes. Query strings are dropped from page URLs in locations and in mixed-content evidence.
- The guest cookie is `__Host-sealant_guest`. Turnstile checks the hostname with real keys. Lab mode needs `SEALANT_VULN_LAB=1` exactly. The guest session's internal ID is never sent to the browser.
- `chrono` was replaced by `time`, because of RUSTSEC-2026-0543 (chrono unmaintained). cargo-deny allows unpublished internal path dependencies.

### Not done in M1
- Legacy TLS 1.0/1.1 detection (needs OpenSSL), plus GraphQL, Swagger, admin panels, subdomain takeover and CVE fingerprints. These are listed in docs/OPEN_QUESTIONS.md.
- Generated OpenAPI types. The frontend types are hand-written for now.

## M0. Foundations (unreleased)

### Added
- Docs split verbatim from `docs/BRIEF.md` into `CLAUDE.md`, `.claude/agents/security-reviewer.md` and `docs/` (SPEC, CHECKS, PRESETS, AI, THREAT_MODEL, PLANS, DESIGN, MILESTONES, OPEN_QUESTIONS). Plan in `docs/PLAN.md`.
- Cargo workspace: `api` (`/healthz` with request IDs, timeouts and JSON tracing), `worker` (starts and waits), `scanner-core` (Check trait, findings model, ship-readiness score and grade), `vuln-lab`.
- Workspace lints deny `unwrap()`, `expect()`, `dbg!` and `unsafe` outside tests; `clippy.toml` bans `reqwest::Client` and friends outside safe-http.
- `vuln-lab` fixtures on 127.0.0.1: Express API and Vite + Supabase, each with a clean twin. Fake secrets are assembled at runtime.
- Web app: React 19, TypeScript strict, Vite, Tailwind v4 tokens, Archivo and Martian Mono self-hosted, React Router 7, MobX 6.
- Class components: Button, Input, Tag, Panel, Dialog, Rail, ErrorBoundary; `withRouter` adapter; theme store with system, light and dark.
- `/design-system` route showing every token and component in light and dark.
- ESLint rule `sealant/no-hooks-outside-adapters`, with a test proving it fails outside `src/lib/adapters/`; `dangerouslySetInnerHTML` banned.
- Docker Compose (Postgres, API, worker, Chromium on an internal-only network, web behind Caddy, optional Ollama).
- CI: `scripts/ci.sh` and a GitHub Actions workflow with actions pinned by commit SHA; cargo-deny, cargo-audit and pnpm audit.

### Security
- Ollama moved to its own internal `ai` network shared only with the worker, and given dropped capabilities, no-new-privileges, a read-only filesystem and resource limits. Chromium can no longer reach it.
- Memory, CPU and PID limits on postgres, api and worker.
- Caddy caps `/api/*` request bodies at 1 MB.
- `packageManager` pins pnpm by SHA-512, so corepack verifies the download.
- API and worker shut down on SIGTERM as well as Ctrl-C.
- vuln-lab's fake database URL is assembled at runtime like the other fake secrets.

### Changed from the brief and plan
- `safe-http`, `db`, the redacting tracing layer, HTTPS fixtures, and the `withTheme` and `withMediaQuery` adapters moved to M1. The egress proxy, firewall rules and Chromium seccomp profile moved to M2. See `docs/PLAN.md` section 6.
- The web app and Caddy are one image (`web`): Caddy serves the built app and proxies `/api` and `/healthz`.
- `--danger` text colour darkened to `#B0341E` (light) and lightened to `#EE826B` (dark), so the High tag's text and error messages reach 4.5:1. Tag fills keep the brand red. Dark-mode surface, muted and accent values are new; the brief gives only the page background.
- TypeScript pinned to 6.0, because typescript-eslint does not support 7 yet.
