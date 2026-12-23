---
type: object
cluster: bindings
universe: live
status: verified
verified_at: 2026-12-23
verified_commit: 4c529e2
entity: crates/dry-exec-pyo3/src/lib.rs
---

# PyO3 FFI Bridge (`_dry_exec_ffi`, `PyNativeTrial`, `run_native_trial`)

Exposes the shared `dry-exec-core::trial` engine (`run_native_trial`, `NativeTrial`, `recover_workspace_journals`) to Python under `py.detach`, plus **leftover** non-workspace `execute_isolated_action` for synthetic/ephemeral compatibility tests.

## Why this shape

`NativeTrial` wraps `Arc<TrialHandle>` (`crates/dry-exec-pyo3/src/lib.rs:141`) so Python workspace trials execute and commit through the exact same Rust state machine as C callers, while releasing the GIL during execution and I/O.

## Shape

- Live shared entrypoints: `PyNativeTrial` (`#[pyclass(name = "NativeTrial")]`), `run_native_trial`, `recover_workspace_journals`, `isolation_capabilities`: `crates/dry-exec-pyo3/src/lib.rs:141`, `232`, `267`, `1060`
- Leftover non-workspace entrypoint: `execute_isolated_action`, `send_mock_http_request`: `crates/dry-exec-pyo3/src/lib.rs:23`, `437`
- macOS Python stdlib runtime path propagation: `detect_python_runtime_paths`: `crates/dry-exec-pyo3/src/lib.rs:94`
- Typed Python stub: `python/dry_exec/_dry_exec_ffi.pyi:75-110`

Citations: `crates/dry-exec-pyo3/src/lib.rs:94-270`, `python/dry_exec/_dry_exec_ffi.pyi:75-110`

## Connected to

- **owns:** Python exception mapping (`IsolationSetupError`, `SyscallBoundaryError`, `StateDeltaComputationError`, `SchemaViolationError`) and `delta_to_pydict`
- **owned-by:** `pyproject.toml` (`maturin` extension `_dry_exec_ffi`)
- **joins:** [trial-config-and-handle](../trial/trial-config-and-handle.md), [python-sdk](python-sdk.md)
- **looks-like-but-is-not:** [libdryexec-c-abi](libdryexec-c-abi.md) (C99 ABI, zero Python)

## If you change this

- **Hits:** `python/dry_exec/_dry_exec_ffi.pyi`, `python/dry_exec/client.py`, `mypy`, `tests/test_sdk.py`, `tests/test_cross_language_parity.py`, `tests/test_architecture_and_contracts.py`
- **Does not hit:** `include/dryexec.h`, `crates/dry-exec-c/`

## Surfaces

| Surface | Role |
|---|---|
| `python/dry_exec/client.py` | Calls `run_native_trial` or `execute_isolated_action` via `_dry_exec_ffi` |
| `maturin develop` | Compiles native module into `.venv` |

## See

- Source: `crates/dry-exec-pyo3/src/lib.rs`
- Type stub: `python/dry_exec/_dry_exec_ffi.pyi`
