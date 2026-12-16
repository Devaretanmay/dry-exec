# AGENT DIRECTIVES: `dry-exec`

## Identity & Purpose
`dry-exec` is an ephemeral execution primitive and deterministic state delta engine for autonomous execution loops. It provides the kernel-level execution layer to explore state mutations without committing changes to durable environments.

## Repository Architecture & Loops
- **Loop 1: Kernel Isolation Boundary** (`crates/dry-exec-core/src/isolation/`):
  - Linux namespaces (`CLONE_NEWPID`, `CLONE_NEWNET`, `CLONE_NEWNS`, `CLONE_NEWIPC`, `CLONE_NEWUTS`).
  - Host-backed mounts remounted read-only inside the mount namespace; only the ephemeral root, a sterile `/proc`, and device nodes remain writable.
  - `seccomp-bpf` cBPF filter compiler with `SECCOMP_RET_TRAP` for syscall interception.
  - macOS Seatbelt sandbox profile with strict writable-root confinement to workspace/temp subtrees.
  - IPC sync socketpair for child-parent lifecycle coordination.
- **Loop 2: State Delta Engine** (`crates/dry-exec-core/src/delta/`):
  - Copy-on-Write (CoW) memory mapping (`MAP_PRIVATE`).
  - Kernel soft-dirty bitfield tracking via `/proc/[pid]/pagemap` in $O(P_{\text{dirty}})$ time.
  - Ephemeral `tmpfs` inode diffing for filesystem mutations on Linux; APFS `clonefile` baseline diffing on macOS.
- **Loop 3: Shared Trial Engine, C ABI (`libdryexec`) & PyO3 FFI** (`crates/dry-exec-core/src/trial/`, `crates/dry-exec-c/`, `include/dryexec.h`, `crates/dry-exec-pyo3/`, `python/dry_exec/`):
  - `dry_exec_core::trial` owns cross-platform isolated command orchestration, stale-workspace conflict detection, persistent journaled commit/recovery, and 7-state lifecycle (`PendingReview`, `Committed`, `RolledBack`, `RecoveryNeeded`, etc.) preserving the calibrated `0.5` risk threshold.
  - `crates/dry-exec-c` exposes zero-Python C99 `libdryexec` (`cdylib` + `staticlib`) with `cbindgen`-generated `include/dryexec.h` (verified in CI for header drift), ABI/struct-size validation, explicit approval semantics, resource limits, and capture-completeness/truncation metadata.
  - Non-blocking PyO3 FFI bridge releasing Python GIL via `py.allow_threads` with `NativeTrial` delegating workspace trials to `dry_exec_core::trial`, typed stub (`_dry_exec_ffi.pyi`), and PEP 561 `py.typed` marker.
- **Loop 4: Transparent Network Proxy** (`crates/dry-exec-core/src/delta/network.rs`):
  - Loopback network namespace redirection.
  - Deterministic schema mocking with per-route `latency_ms`/`jitter_ms` egress simulation, CRLF header sanitization, 500ms timeout bound, and `503` backpressure on connection limit.
  - `network_mutations` recorded in `StateDelta`.
- **Loop 5: Production Examples** (`examples/`):
  - `examples/getting_started/`: Minimal setup.
  - `examples/`: Self-correcting DB migrations and API payment exploration.
  - `examples/integrations/`: LangChain tool wrapper.
- **Loop 6: Static Enforcement, Architecture Tests & CI/CD** (`.github/`, `docker/`, `scripts/`, `tests/`):
  - Rust workspace enforces `#![cfg_attr(not(test), deny(clippy::unwrap_used))]` and `-D warnings`.
  - Python SDK enforces `ruff`, `black`, `mypy`, and architectural/contract tests in `tests/test_architecture_and_contracts.py`.
  - GitHub Actions workflows for linting, Rust core tests, macOS Seatbelt verification, and Linux kernel boundary verification.

## Linguistic Compliance Directives
All documentation and implementations must maintain engineering precision without anthropomorphic or defensive abstractions:
- Required concepts: deterministic, ephemeral, isolated, state-mutation, boundary, control flow, primitive, execution layer, namespace, syscall interception, state delta, type-safe, transparent proxy, autonomous execution loop.

## Build & Test Instructions
- **Static Checks & Linguistic Lint**:
  `./scripts/lint.sh`
- **Rust Core Tests & Clippy**:
  `cargo test --workspace && cargo clippy --workspace --tests -- -D warnings`
- **Python Typecheck, Lint & Integration Tests**:
  `mypy && ruff check . && black --check . && python3 -m pytest tests/ -v`
- **Containerized Verification Matrix (local Docker)**:
  `./docker/build.sh && docker run --rm --privileged --cap-add=SYS_ADMIN --cap-add=SYS_PTRACE dry-exec-test-harness`
