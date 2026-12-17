# AGENT DIRECTIVES: `dry-exec`

## Identity & Purpose
`dry-exec` is an ephemeral execution primitive and deterministic state delta engine for autonomous execution loops. It provides the kernel-level execution layer to explore state mutations without committing changes to durable environments.

## Repository Architecture & Subsystems
- **Kernel Isolation Boundary** (`crates/dry-exec-core/src/isolation/`):
  - Linux namespaces (`CLONE_NEWPID`, `CLONE_NEWNET`, `CLONE_NEWNS`, `CLONE_NEWIPC`, `CLONE_NEWUTS`).
  - Host-backed mounts remounted read-only inside the mount namespace; only the ephemeral root, a sterile `/proc`, and device nodes remain writable (plus the trial workspace when bound).
  - `seccomp-bpf` cBPF filter compiler with `SECCOMP_RET_TRAP` for syscall interception (`try_compile_bpf` validates allowlist jump ceilings).
  - macOS Seatbelt sandbox profile with strict writable-root confinement to workspace/temp subtrees and `kqueue` event-driven exit/timeout monitoring.
  - IPC sync socketpair for child-parent lifecycle coordination.
- **State Delta Engine** (`crates/dry-exec-core/src/delta/`):
  - Copy-on-Write (CoW) memory mapping (`MAP_PRIVATE`) using runtime OS page size.
  - Kernel soft-dirty bitfield tracking via `/proc/[pid]/pagemap` in $O(P_{\text{dirty}})$ time.
  - Ephemeral `tmpfs` inode diffing for filesystem mutations on Linux; APFS `clonefile` baseline diffing on macOS, with single-pass `O_NOFOLLOW` content hashing and bounded prefix delta capture.
- **Shared Trial Engine, C ABI (`libdryexec`) & PyO3 FFI** (`crates/dry-exec-core/src/trial/`, `crates/dry-exec-c/`, `include/dryexec.h`, `crates/dry-exec-pyo3/`, `python/dry_exec/`):
  - `dry_exec_core::trial` owns cross-platform isolated command orchestration, stale-workspace conflict detection, persistent journaled commit/recovery, and 7-state lifecycle (`Running`, `PendingReview`, `Committing`, `Committed`, `RolledBack`, `Failed`, `RecoveryNeeded`) preserving the calibrated `0.5` risk threshold.
  - `crates/dry-exec-c` exposes zero-Python C99 `libdryexec` (`cdylib` + `staticlib`) with `cbindgen`-generated `include/dryexec.h` (verified in CI for header drift), ABI/struct-size validation, explicit approval semantics, resource limits, and capture-completeness/truncation metadata.
  - Non-blocking PyO3 FFI bridge releasing Python GIL via `py.detach` with `NativeTrial` delegating workspace trials to `dry_exec_core::trial`, typed stub (`_dry_exec_ffi.pyi`), and PEP 561 `py.typed` marker.
- **Transparent Network Proxy** (`crates/dry-exec-core/src/delta/network.rs`):
  - Loopback network namespace redirection using OS-ephemeral port `0` binding and `libc::poll` accept wait.
  - Deterministic schema mocking with per-route `latency_ms`/`jitter_ms` egress simulation, HTTP framing/smuggling checks (`400` on ambiguous `Content-Length` or `Host`), cached per-host TLS `CONNECT` certs, CRLF header sanitization, 500ms timeout bound, and `503` backpressure on connection limit.
  - `network_mutations` recorded in `StateDelta`.
- **Examples & C Samples** (`examples/`):
  - `examples/getting_started/`: Minimal setup.
  - `examples/`: Self-correcting DB migrations, API payment exploration, and C99 `workspace_trial.c`.
  - `examples/integrations/`: LangChain tool wrapper.
- **Static Enforcement, Architecture Tests & CI/CD** (`.github/`, `docker/`, `scripts/`, `tests/`):
  - Rust workspace enforces `#![cfg_attr(not(test), deny(clippy::unwrap_used))]` and `-D warnings`, including optional `--features laya`.
  - Python SDK enforces `ruff`, `ruff format --check .`, `.venv/bin/mypy` (covering package, examples, and tests), and architectural/contract tests in `tests/test_architecture_and_contracts.py`.
  - GitHub Actions workflows for Linux & macOS linting, `shellcheck`, `cbindgen` drift check, Rust core tests, macOS Seatbelt verification, C/C++ checks, and Linux kernel boundary verification.

## Linguistic Compliance Directives
All documentation and implementations must maintain engineering precision without anthropomorphic or defensive abstractions:
- Required concepts: deterministic, ephemeral, isolated, state-mutation, boundary, control flow, primitive, execution layer, namespace, syscall interception, state delta, type-safe, transparent proxy, autonomous execution loop.

## Build & Test Instructions
- **Static Checks & Linguistic Lint**:
  `./scripts/lint.sh`
- **Rust Core Tests & Clippy**:
  `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo clippy -p dry-exec-core --features laya -- -D warnings`
- **C99 & C++17 `libdryexec` Checks**:
  `./scripts/test-c.sh`
- **Python Typecheck, Lint & Integration Tests**:
  `.venv/bin/mypy && ruff check . && ruff format --check . && .venv/bin/python -m pytest tests/ -v`
- **Containerized Verification Matrix (local Docker)**:
  `./docker/build.sh && docker run --rm --privileged dry-exec-test-harness`
