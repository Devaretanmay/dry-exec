# Change-Impact Index (`effects`)

Before modifying a subsystem, open the cards listed for that surface, verify downstream contracts, and check the listed external consumers.

## Impact matrix

| If you are changing... | Open these cards first | Also moves / verify |
|---|---|---|
| `crates/dry-exec-core/src/trial/` (`TrialConfig`, `TrialHandle`, `commit.rs`, `recovery.rs`) | [trial-config-and-handle](../objects/trial/trial-config-and-handle.md), [commit-and-journal](../objects/trial/commit-and-journal.md) | `dry-exec-c/src/{options,handles,error}.rs`, `dry-exec-pyo3/src/lib.rs`, `tests/test_cross_language_parity.py`, `trial_engine_tests.rs` |
| `crates/dry-exec-core/src/decision/` | [decision-receipt](../objects/trial/decision-receipt.md), [trial-lifecycle](../processes/trial-lifecycle.md) | `DEFAULT_AUTO_COMMIT_THRESHOLD` (`0.5`), `laya` feature (`cargo clippy -p dry-exec-core --features laya`), `python/dry_exec/decision.py`, `tests/test_decision.py` |
| `crates/dry-exec-core/src/delta/` (`fs.rs`, `network.rs`, `pagemap.rs`) | [state-delta-and-fs](../objects/delta/state-delta-and-fs.md), [network-proxy](../objects/delta/network-proxy.md) | `dry-exec-c/src/inspection.rs`, `delta_to_pydict`, `python/dry_exec/_dry_exec_ffi.pyi`, `c_abi_test.rs` |
| `crates/dry-exec-core/src/isolation/` (`process.rs`, `macos_*`, `landlock.rs`, `seccomp.rs`) | [linux-process-boundary](../objects/boundary/linux-process-boundary.md), [macos-seatbelt-boundary](../objects/boundary/macos-seatbelt-boundary.md) | Linux clippy (`--target x86_64-unknown-linux-gnu`), `loop1_loop2_tests.rs`, `macos_tests.rs`, `tests/container/run_suite_inside_container.sh` |
| `crates/dry-exec-c/` or `crates/dry-exec-c/dryexec.pc.in` | [libdryexec-c-abi](../objects/bindings/libdryexec-c-abi.md), [abi-sync-and-ci](../processes/abi-sync-and-ci.md) | Regenerate `include/dryexec.h` (`cbindgen`), update `tests/c/test_libdryexec.c`, `./scripts/test-c.sh`, `.github/workflows/release.yml` |
| `crates/dry-exec-pyo3/src/lib.rs` or `python/dry_exec/` | [pyo3-ffi-bridge](../objects/bindings/pyo3-ffi-bridge.md), [python-sdk](../objects/bindings/python-sdk.md) | `python/dry_exec/_dry_exec_ffi.pyi`, `tests/test_architecture_and_contracts.py` (AST `getattr` check), `ruff`, `mypy`, `maturin develop` |
| `scripts/`, `docker/`, `.github/` | [abi-sync-and-ci](../processes/abi-sync-and-ci.md) | `shellcheck`, `./scripts/lint.sh`, `docker/Dockerfile.ci` (`cbindgen` + test deps) |

## External consumers (reverse walk)

Changes to versions, symbols, headers, or `pkg-config` templates affect consumers outside this tree:

- **PyPI (`dry-exec`)** — PEP 561 wheel built via `maturin` (`pyproject.toml`, `.github/workflows/release.yml`)
- **crates.io (`dry-exec-core`, `dry-exec-c`)** — published via `CARGO_REGISTRY_TOKEN` (`.github/workflows/release.yml`)
- **C/C++ release tarballs** — `libdryexec-{linux-x86_64,macos-arm64}.tar.gz` shipping `include/dryexec.h` + `libdryexec.{a,so,dylib}` + `dryexec.pc` (`dryexec.pc.in`)
- **Local `.venv` & agent tools** — `AGENTS.md`, `CLAUDE.md` (`@AGENTS.md`), `GEMINI.md` (`@./AGENTS.md`)
