#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> Building Rust workspace (dry-exec-core, dry-exec-c, dry-exec-pyo3)..."
cargo build --workspace

if command -v maturin >/dev/null 2>&1; then
    echo "==> Building Python extension with maturin..."
    maturin build --target-dir target/maturin
fi

echo "==> Build completed successfully."
