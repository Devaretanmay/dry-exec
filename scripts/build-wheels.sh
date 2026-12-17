#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output_dir="${repo_root}/target/release-wheels"
python_bin="${PYTHON_BIN:-python3}"

cd "${repo_root}"
mkdir -p "${output_dir}"

if ! "${python_bin}" -m maturin --version >/dev/null 2>&1; then
  echo "ERROR: maturin is required in ${python_bin}. Install: ${python_bin} -m pip install 'maturin>=1.8,<2.0'"
  exit 1
fi

maturin build --release --locked --interpreter "${python_bin}" --out "${output_dir}" "$@"
test -n "$(find "${output_dir}" -maxdepth 1 -name '*.whl' -print -quit)"
echo "wheel-build-ok"
