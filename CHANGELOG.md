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
