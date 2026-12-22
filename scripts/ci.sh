#!/usr/bin/env bash
# Every CI step, in order. Run from anywhere: scripts/ci.sh
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n== %s\n' "$*"; }

step "cargo fmt";    cargo fmt --check
step "cargo clippy"; cargo clippy --all-targets -- -D warnings
step "cargo test";   cargo test
step "cargo deny";   cargo deny check
step "cargo audit";  cargo audit

cd apps/web
step "pnpm install";  pnpm install --frozen-lockfile
step "typecheck";     pnpm typecheck
step "lint";          pnpm lint
step "unit tests";    pnpm test
step "playwright browser"; pnpm exec playwright install ${CI:+--with-deps} chromium
step "e2e";           pnpm e2e
step "pnpm audit";    pnpm audit --audit-level high

printf '\nAll checks passed.\n'
