#!/usr/bin/env bash
# The same checks CI runs. Offline: needs no cloud credentials.
# `cargo deny` fetches only the public RustSec advisory DB; pass DENY_OFFLINE=1 to skip fetching.
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n==> %s\n' "$*"; }

step "fmt";        cargo fmt --all --check
step "clippy";     cargo clippy --workspace --all-targets -- -D warnings
step "pebble";     ./scripts/fetch-pebble.sh
step "test";       cargo test --workspace
step "doc tests";  cargo test --workspace --doc
if [ "${DENY_OFFLINE:-0}" = "1" ]; then
  step "deny (no fetch)"; cargo deny --offline check 2>/dev/null || cargo deny check --disable-fetch
else
  step "deny";     cargo deny check
fi
step "license headers"; ./scripts/license-headers.sh
step "secret scan"; ./scripts/secret-scan.sh
printf '\nall checks passed\n'
