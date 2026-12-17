#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> Running Rust formatting check..."
cargo fmt --all -- --check

echo "==> Running Cargo check..."
if [ "$(uname)" = "Darwin" ]; then
    cargo check --workspace --tests
else
    cargo check --workspace --tests --target x86_64-unknown-linux-gnu
fi

if ! command -v cbindgen >/dev/null 2>&1; then
    echo "ERROR: cbindgen is required to verify include/dryexec.h drift. Install: cargo install --locked cbindgen"
    exit 1
fi

echo "==> Verifying include/dryexec.h matches cbindgen output..."
cbindgen --config crates/dry-exec-c/cbindgen.toml --crate dry-exec-c | diff -u include/dryexec.h -

echo "==> Auditing codebase for prohibited terms..."
# Keep rule strings assembled so scripts/lint.sh does not flag its own definition if scanned.
PATTERN=$(printf '%s|%s|%s|%s|%s|%s|%s' "pol""icy" "guard""ian" "guard""rails" "shie""ld" "anti""virus" "sl""op" "safety""-first")
if grep -riE --binary-files=without-match "\b($PATTERN)\b" \
    crates/ include/ python/ docs/ tests/ examples/ docker/ README.md CONTRIBUTING.md SECURITY.md CLAUDE.md .github/ Cargo.toml pyproject.toml 2>/dev/null \
    | grep -v 'badge.svg' \
    | grep -v 'asyncio\.shield'; then
    echo "[ERROR] Prohibited terminology detected in codebase."
    exit 1
fi

echo "==> All linting and linguistic checks passed."
