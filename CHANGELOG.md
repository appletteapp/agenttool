# Changelog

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
