#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> Building Rust workspace (dry-exec-core, dry-exec-c, dry-exec-pyo3)..."
cargo build --workspace

PYTHON_BIN="${PYTHON_BIN:-}"
if [ -z "$PYTHON_BIN" ]; then
    if [ -x "$ROOT/.venv/bin/python" ]; then
        PYTHON_BIN="$ROOT/.venv/bin/python"
    else
        PYTHON_BIN="python3"
    fi
fi

if ! "$PYTHON_BIN" -m maturin --version >/dev/null 2>&1; then
    echo "ERROR: maturin is required to build the Python extension ($PYTHON_BIN -m pip install 'maturin>=1.8,<2.0')."
    exit 1
fi

echo "==> Building Python extension with maturin..."
"$PYTHON_BIN" -m maturin build --target-dir target/maturin

echo "==> Build completed successfully."
