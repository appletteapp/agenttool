#!/usr/bin/env bash
# Every CI step, in order. Run from anywhere: scripts/ci.sh
# Uses $DATABASE_URL if set (CI), otherwise starts the project-local Postgres.
set -euo pipefail
command -v cargo >/dev/null || export PATH="$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")/.."

step() { printf '\n== %s\n' "$*"; }

if [ -z "${DATABASE_URL:-}" ]; then
  step "local postgres"
  DATABASE_URL="$(scripts/dev-db.sh start)"
fi
export DATABASE_URL DATABASE_ADMIN_URL="${DATABASE_ADMIN_URL:-$DATABASE_URL}"
LAB=(--features api/vuln-lab --features worker/vuln-lab)

step "cargo fmt";          cargo fmt --check
step "sqlx offline data";  SQLX_OFFLINE=false cargo sqlx prepare --workspace --check -- --all-targets --all-features
export SQLX_OFFLINE=true
step "cargo clippy";       cargo clippy --all-targets -- -D warnings
step "cargo clippy (lab)"; cargo clippy --all-targets "${LAB[@]}" -- -D warnings
# Browser tests (crates/browser, crates/checks) need a real Chromium and fail
# without one. Use Playwright's build unless SEALANT_CHROMIUM is already set.
step "chromium for cargo tests"
(cd apps/web && pnpm install --frozen-lockfile >/dev/null && pnpm exec playwright install ${CI:+--with-deps} chromium)
if [ -z "${SEALANT_CHROMIUM:-}" ]; then
  SEALANT_CHROMIUM="$(cd apps/web && node -e "console.log(require('@playwright/test').chromium.executablePath())")"
fi
export SEALANT_CHROMIUM
step "cargo test";         cargo test
step "build guards";       scripts/check-guards.sh
step "cargo deny";         cargo deny check
step "cargo audit";        cargo audit

cd apps/web
step "pnpm install";  pnpm install --frozen-lockfile
step "typecheck";     pnpm typecheck
step "lint";          pnpm lint
step "unit tests";    pnpm test
step "e2e";           pnpm e2e
step "pnpm audit";    pnpm audit --audit-level high

printf '\nAll checks passed.\n'
