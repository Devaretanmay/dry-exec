#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> Running Rust formatting check..."
cargo fmt --all -- --check

case "${1:-}" in
    "")
        echo "==> Running Cargo check..."
        cargo check --workspace --tests
        ;;
    --skip-cargo-check)
        # CI already compiles these targets with Clippy.
        ;;
    *)
        echo "Usage: $0 [--skip-cargo-check]" >&2
        exit 2
        ;;
esac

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
    crates/ include/ python/ docs/ tests/ examples/ docker/ scripts/ map/ AGENTS.md CLAUDE.md GEMINI.md README.md CONTRIBUTING.md SECURITY.md .github/ Cargo.toml pyproject.toml 2>/dev/null \
    | grep -v 'badge.svg' \
    | grep -v 'asyncio\.shie'"ld" \
    | grep -v '^scripts/lint\.sh:'; then
    echo "[ERROR] Prohibited terminology detected in codebase."
    exit 1
fi

if command -v python3 >/dev/null 2>&1; then
    echo "==> Verifying ICM map links and input paths..."
    python3 -I map/_tools/links.py .
fi

echo "==> All linting and linguistic checks passed."
