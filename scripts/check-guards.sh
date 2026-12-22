#!/usr/bin/env bash
# Proves two build-time guards still fire (CLAUDE.md rules):
#  1. a release build with safe-http's `vuln-lab` feature refuses to compile;
#  2. clippy rejects a reqwest::Client built outside safe-http.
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
