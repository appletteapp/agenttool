#!/usr/bin/env bash
# Backend for Playwright: a fresh sealant_e2e database, vuln-lab on 127.0.0.1,
# the worker and the API, all in vuln-lab mode (debug builds only).
# The API listens on 127.0.0.1:8787; `pnpm preview` proxies /api to it.
set -euo pipefail
command -v cargo >/dev/null || export PATH="$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")/.."

if [ -z "${DATABASE_ADMIN_URL:-}" ]; then
  DATABASE_ADMIN_URL="$(scripts/dev-db.sh start)"
fi
E2E_DB_URL="${DATABASE_ADMIN_URL%/*}/sealant_e2e"
psql "$DATABASE_ADMIN_URL" -qc "drop database if exists sealant_e2e with (force)" -c "create database sealant_e2e"

cargo build -q -p vuln-lab -p api -p worker --features api/vuln-lab,worker/vuln-lab

trap 'kill 0' EXIT
rm -f "${TMPDIR:-/tmp}/sealant-vuln-lab-ca.pem"
VULN_LAB_BASE_PORT=4101 target/debug/vuln-lab &
for _ in $(seq 1 50); do
  [ -f "${TMPDIR:-/tmp}/sealant-vuln-lab-ca.pem" ] && break
  sleep 0.1
done

# Migrate as the owner, then run the services as their own roles.
role_url() { sed -E "s#^(postgres(ql)?://)[^@/]*@#\1$1:e2e-only@#" <<<"$E2E_DB_URL"; }
DATABASE_URL="$E2E_DB_URL" SEALANT_APP_DB_PASSWORD=e2e-only SEALANT_SYSTEM_DB_PASSWORD=e2e-only \
  RUST_LOG=warn target/debug/api migrate
export DATABASE_APP_URL="$(role_url sealant_app)" DATABASE_SYSTEM_URL="$(role_url sealant_system)"
export SEALANT_VULN_LAB=1 VULN_LAB_BASE_PORT=4101 RUST_LOG="${RUST_LOG:-warn}"
export SEALANT_AI_KEK="$(openssl rand -base64 32)"
WORKER_CONCURRENCY=4 target/debug/worker &
SEALANT_MASTER_KEY="$(openssl rand -base64 32)" \
APP_ORIGIN=http://127.0.0.1:4173 API_ADDR=127.0.0.1:8787 TRUSTED_PROXY=127.0.0.1 \
  TURNSTILE_SITE_KEY=1x00000000000000000000AA target/debug/api &
wait
