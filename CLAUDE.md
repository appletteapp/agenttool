# Sealant

Scans websites built with AI tools for security flaws and generates fixes.
Spec: docs/SPEC.md. Current milestone: docs/MILESTONES.md.

## Commands
- docker compose up -d            # Postgres, Chromium, egress proxy, optional Ollama
- cargo run -p api -- migrate          # owner credential; sets the service roles' passwords
- cargo run -p api | cargo run -p worker   # log in as sealant_app / sealant_system (see .env.example)
- cd apps/web && pnpm dev
- cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
- cd apps/web && pnpm typecheck && pnpm lint && pnpm test && pnpm e2e
- cargo run -p vuln-lab           # fixture apps on 127.0.0.1, tests only

## Rules
- Rust: no unwrap()/expect() outside tests. thiserror in libraries, anyhow only in binaries. SQL only through sqlx macros.
- All outbound HTTP goes through safe_http::Client. Never build a reqwest::Client directly.
- The `vuln-lab` feature lets safe-http reach 127.0.0.1 for tests. Release builds must fail to compile with it on.
- New check = implement Check + register it + a fixture that fires + a clean twin that stays silent + a row in docs/CHECKS.md.
- Active checks use Mode::ActiveSafe or Mode::ActiveIntrusive. The scheduler enforces verification; never bypass it.
- Found secrets: store fingerprint plus first 4 and last 4 characters only. Never log secrets, API keys, cookies or tokens.
- AI: prompts are versioned files in crates/ai/prompts. Validate every output against its JSON schema. Always fence scanned content as untrusted.
- Frontend: class components only. Hooks only in src/lib/adapters. Tailwind classes with @theme tokens. Phosphor icons. Render scan evidence as text, never HTML.
- Copy: sentence case, plain verbs, no ALL-CAPS labels, no emoji, no invented stats.
- Never guess external API shapes or model IDs. Read the current docs and link them in a comment.

## Workflow
- Plan before coding. One milestone at a time. Stop at the end of each for review.
- Run the security-reviewer subagent before reporting a milestone.
- Update docs/MILESTONES.md and CHANGELOG.md at the end of each milestone.
