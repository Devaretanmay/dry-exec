---
type: process
status: verified
verified_at: 2026-12-23
verified_commit: 4c529e2
consumes:
  - ../objects/bindings/python-sdk.md
  - ../objects/bindings/libdryexec-c-abi.md
  - ../objects/trial/trial-config-and-handle.md
produces:
  - ../objects/delta/state-delta-and-fs.md
  - ../objects/trial/decision-receipt.md
---

# trial-lifecycle

Validates inputs and host capabilities, executes the action inside a fresh scratch/boundary copy, and emits an uncommitted `TrialHandle` carrying `StateDelta` and `DecisionReceipt`.

## Input -> Movement -> Output

A caller passes `argv`, resource limits, optional `workspace_dir`, and mock endpoints into `dryexec_trial_run` or `run_native_trial`. The engine clones `workspace_dir` into a `TolerantTempDir` scratch tree plus a frozen `T=0` baseline copy, runs the platform sandbox, and computes a bounded `StateDelta` + scalar `DecisionReceipt`. No durable workspace files change until `commit()` is approved.

## Why this shape

Separating trial execution from workspace application lets agents and C embedders inspect exact filesystem diffs, deferred execution hazards, and network breaches before deciding whether to commit or discard.

## Steps

1. Validate `argv`, `auto_commit_threshold` (`0.0..=1.0`), `rootless` (rejected on macOS), and `minimum_security_level` in `crates/dry-exec-core/src/trial/runner.rs:40-65`.
2. Canonicalize `workspace_dir`, check pre-trial `max_workspace_bytes`, snapshot `T=0` inodes, and clone into `scratch_dir` + `baseline_capture` in `crates/dry-exec-core/src/trial/runner.rs:70-120`.
3. Execute Linux (`execute_isolated_process_with_inspection` + `drain_pipes_with_poll`) or macOS (`execute_macos_command_with_limits` via Seatbelt) and check post-trial `max_workspace_bytes` (`runner.rs:133-142`, `284`, `455`, `479`).
4. Hash any baseline files deleted by the trial, evaluate `DeltaSummary` -> `DecisionReceipt`, and return `TrialHandle` (`runner.rs:145-190`).

## If you change this

- **Hits:** [workspace-commit-recovery](workspace-commit-recovery.md) (depends on `baseline_snapshot`, `baseline_hashes`, and `TrialHandle`), [libdryexec-c-abi](../objects/bindings/libdryexec-c-abi.md), [pyo3-ffi-bridge](../objects/bindings/pyo3-ffi-bridge.md)
- **Does not hit:** `NetworkMockSchema` matching rules inside `delta/network.rs`

## Surfaces

| Surface | Role |
|---|---|
| `dryexec_trial_run` (`crates/dry-exec-c/src/handles.rs:182`) | Runs and wraps `TrialHandle` for C callers |
| `run_native_trial` (`crates/dry-exec-pyo3/src/lib.rs:232`) | Runs under `py.detach` and returns `(RawStateDeltaDict, NativeTrial)` |

## See

- Objects: [trial-config-and-handle](../objects/trial/trial-config-and-handle.md), [linux-process-boundary](../objects/boundary/linux-process-boundary.md), [macos-seatbelt-boundary](../objects/boundary/macos-seatbelt-boundary.md)
- Source: `crates/dry-exec-core/src/trial/runner.rs`
