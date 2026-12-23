---
type: process
status: verified
verified_at: 2026-12-23
verified_commit: 4c529e2
consumes:
  - ../objects/bindings/libdryexec-c-abi.md
  - ../objects/bindings/pyo3-ffi-bridge.md
  - ../objects/bindings/python-sdk.md
produces:
  - ../effects/CONTEXT.md
---

# abi-sync-and-ci

Synchronizes the generated C header, PyO3 type stubs, ICM link checks, and cross-platform test gates before merging or tagging a release.

## Input -> Movement -> Output

Edits to Rust FFI surfaces or Python/ICM files trigger deterministic local and CI gates covering `cbindgen` parity, Clippy (`default` + `--features laya`), C99/C++17 static/dynamic linking, Ruff, strict Mypy, pytest suites, Linux container execution, and release artifact packaging. Any drift between `crates/dry-exec-c` and `include/dryexec.h`, or any broken markdown link, exits non-zero in `scripts/lint.sh`.

## Why this shape

Separately compiled C/C++ hosts and Python `mypy` callers break silently if Rust structs/signatures diverge from `dryexec.h` or `_dry_exec_ffi.pyi`; enforcing sync mechanically in CI prevents header/stub skew.

## Steps

1. Regenerate [include/dryexec.h](../../include/dryexec.h) via `cbindgen --config crates/dry-exec-c/cbindgen.toml --crate dry-exec-c > include/dryexec.h` whenever `crates/dry-exec-c/src` public items change.
2. Regenerate System map indexes and verify links/terminology: `python3 -I map/_tools/index.py ...` and `./scripts/lint.sh`.
3. Verify Rust + C/C++ binaries: `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `./scripts/test-c.sh`.
4. Rebuild Python extension (`maturin develop`) and run Ruff (`check`, `format --check`), `mypy`, and `pytest tests/ -v`.

## If you change this

- **Hits:** `.github/workflows/lint.yml`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `docker/Dockerfile.ci`, `scripts/test-c.sh`
- **Does not hit:** Runtime sandbox behavior inside `dry-exec-core`

## Surfaces

| Surface | Role |
|---|---|
| `scripts/lint.sh` & `.github/workflows/lint.yml` | Format, cargo check, cbindgen drift, terminology, links, ruff, mypy, shellcheck |
| `.github/workflows/ci.yml` & `release.yml` | Linux kernel container suite, macOS Seatbelt suite, PyPI wheels, crates.io, `libdryexec` tarballs |

## See

- Objects: [libdryexec-c-abi](../objects/bindings/libdryexec-c-abi.md), [pyo3-ffi-bridge](../objects/bindings/pyo3-ffi-bridge.md)
- Source: `scripts/lint.sh`, `.github/workflows/ci.yml`
