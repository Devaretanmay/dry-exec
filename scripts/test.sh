#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> Running Cargo workspace tests..."
cargo test --workspace

echo "==> Running C99/C++17 libdryexec verification..."
./scripts/test-c.sh

PYTHON_BIN="${PYTHON_BIN:-}"
if [ -z "$PYTHON_BIN" ]; then
    if [ -x "$ROOT/.venv/bin/python" ]; then
        PYTHON_BIN="$ROOT/.venv/bin/python"
    else
        PYTHON_BIN="python3"
    fi
fi

if ! "$PYTHON_BIN" -m maturin --version >/dev/null 2>&1; then
    echo "ERROR: maturin is required to build _dry_exec_ffi before pytest ($PYTHON_BIN -m pip install 'maturin>=1.8,<2.0')."
    exit 1
fi

echo "==> Building PyO3 extension via maturin develop..."
"$PYTHON_BIN" -m maturin develop

echo "==> Running Python verification tests..."
"$PYTHON_BIN" -m pytest tests/ -v

echo "==> Verification completed successfully."
