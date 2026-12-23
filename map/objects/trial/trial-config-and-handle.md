---
type: object
cluster: trial
universe: live
status: verified
verified_at: 2026-12-23
verified_commit: 4c529e2
entity: crates/dry-exec-core/src/trial/runner.rs
---

# Trial Config & Handle (`TrialConfig`, `TrialHandle`, `TrialState`)

Shared single execution engine orchestrating capability checks, scratch cloning, platform isolation, `StateDelta` computation, decision evaluation, and the 7-state trial lifecycle (`Running` through `Committed` / `RolledBack` / `RecoveryNeeded` / `Failed`).

## Why this shape

Separates sandbox execution from workspace mutation: dropping an uncommitted `TrialHandle` automatically rolls back scratch artifacts (`Drop`), while `TolerantTempDir` relaxes `0o555`/`0o000` permissions on failure paths instead of leaking directories.

## Shape

- `TrialConfig`, `ResourceLimits`, `SecurityLevel`, `HostCapabilities`, `probe_capabilities`, `DEFAULT_AUTO_COMMIT_THRESHOLD` (`0.5`): `crates/dry-exec-core/src/trial/config.rs:8`, `24`, `46`, `54`, `86`, `124`
- `TrialHandle`, `TrialState`, `TrialError`, `remove_tempdir_tolerant`: `crates/dry-exec-core/src/trial/lifecycle.rs:13`, `35`, `103`, `299`
- `run_workspace_trial` (with macOS `rootless` fail-closed check & Linux `drain_pipes_with_poll`): `crates/dry-exec-core/src/trial/runner.rs:40`, `55`

Citations: `crates/dry-exec-core/src/trial/config.rs:8-124`, `crates/dry-exec-core/src/trial/runner.rs:40`

## Connected to

- **owns:** Scratch & frozen `T=0` baseline directories until commit or rollback
- **owned-by:** [libdryexec-c-abi](../bindings/libdryexec-c-abi.md) (`DryexecTrial`) and [pyo3-ffi-bridge](../bindings/pyo3-ffi-bridge.md) (`PyNativeTrial`)
- **joins:** [linux-process-boundary](../boundary/linux-process-boundary.md), [macos-seatbelt-boundary](../boundary/macos-seatbelt-boundary.md), [commit-and-journal](commit-and-journal.md), [decision-receipt](decision-receipt.md)
- **looks-like-but-is-not:** Python `client.Trial` (`python/dry_exec/client.py:154`, thin async facade over `_native_trial` when native)

## If you change this

- **Hits:** `DryexecTrialOptions` (`crates/dry-exec-c/src/options.rs:93`), `DryexecTrialState` (`crates/dry-exec-c/src/handles.rs:19`), `dry_exec_ffi` `run_core_trial`, `crates/dry-exec-core/tests/trial_engine_tests.rs`
- **Does not hit:** `NetworkMockSchema` matching rules (`delta/network.rs`)

## Surfaces

| Surface | Role |
|---|---|
| `crates/dry-exec-c` | Calls `run_workspace_trial` from `dryexec_trial_run` |
| `crates/dry-exec-pyo3` | Calls `run_workspace_trial` from `run_native_trial` under `py.detach` |

## See

- Source: `crates/dry-exec-core/src/trial/runner.rs`
