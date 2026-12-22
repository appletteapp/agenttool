#!/usr/bin/env bash
# Proves three build-time guards still fire (CLAUDE.md rules):
#  1. a release build with safe-http's `vuln-lab` feature refuses to compile;
#  2. clippy rejects a reqwest::Client built outside safe-http;
#  3. release builds carry no test-only routes.
set -euo pipefail
command -v cargo >/dev/null || export PATH="$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")/.."

if cargo check -q -p safe-http --release --features vuln-lab 2>/dev/null; then
  echo "FAIL: release build with vuln-lab compiled" >&2
  exit 1
fi
echo "ok: release + vuln-lab refuses to compile"

probe=target/ban-probe
mkdir -p "$probe/src"
reqwest_version=$(grep -A1 '^name = "reqwest"' Cargo.lock | sed -n 's/^version = "\(.*\)"/\1/p' | head -1)
cat > "$probe/Cargo.toml" <<TOML
[package]
name = "ban-probe"
version = "0.0.0"
edition = "2024"
publish = false
[workspace]
[dependencies]
reqwest = { version = "=$reqwest_version", default-features = false, features = ["rustls"] }
TOML
echo 'pub fn probe() { let _ = reqwest::Client::new(); }' > "$probe/src/lib.rs"
cp clippy.toml "$probe/"
if out=$(cd "$probe" && CARGO_TARGET_DIR=../ban-probe-target cargo clippy -q -- -D warnings 2>&1); then
  echo "FAIL: clippy allowed reqwest::Client outside safe-http" >&2
  exit 1
fi
grep -q "disallowed type \`reqwest::Client\`" <<<"$out" || { echo "FAIL: probe failed for another reason:" >&2; echo "$out" >&2; exit 1; }
echo "ok: clippy bans reqwest::Client outside safe-http"

# 3. Test-only routes (the outbox reader) exist only with the vuln-lab
#    feature: a default release build of the API must not contain them.
cargo build -q --release -p api
if grep -a -q "/dev/outbox" target/release/api; then
  echo "FAIL: release API contains the test-only /dev/outbox route" >&2
  exit 1
fi
echo "ok: release API has no test-only routes"
