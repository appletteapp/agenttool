# Changelog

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
