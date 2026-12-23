---
type: process
status: verified
verified_at: 2026-12-23
verified_commit: 4c529e2
consumes:
  - ../objects/trial/trial-config-and-handle.md
  - ../objects/trial/decision-receipt.md
  - ../objects/delta/state-delta-and-fs.md
produces:
  - ../objects/trial/commit-and-journal.md
---

# workspace-commit-recovery

Authorizes a pending trial, locks the workspace, detects stale external modifications, applies staged mutations behind a write-ahead journal, and restores or preserves recovery artifacts on failure.

## Input -> Movement -> Output

An uncommitted `TrialHandle` enters `TrialHandle::commit` with `CommitAuthorization` (`Normal` or `ApproveEscalated`). After passing decision authorization, conflict checks, and WAL journaling (`.dex_journal_*`), staged files and directories are renamed into the durable workspace. If any step faults, `TransactionJournal::restore_and_cleanup` replays backups and deletes created targets, transitioning to `RecoveryNeeded` and preserving `.dex_journal_*` if restoration itself fails.

## Why this shape

POSIX multi-file renames are not atomic as a group; a write-ahead hex journal (`WORKSPACE_HEX`, `BACKUP`, `CREATED`, `DIR`) makes partial commits recoverable across process crashes (`recover_workspace_journals`) without silently losing pre-existing user files.

## Steps

1. Authorize `DecisionReceipt` (`Blocked`, `Violated`, and `None` always fail; `Allowed + Escalate` requires `ApproveEscalated`): `crates/dry-exec-core/src/trial/lifecycle.rs:64-90`.
2. Acquire exclusive `O_NOFOLLOW` temp lock `dryexec_ws_<hex>.lock` (`WorkspaceFlockGuard::acquire`), normalize paths, assert workspace containment, and verify baseline inodes/digests (`is_replaced_non_dir_ancestor` permits baseline files replaced by dirs): `crates/dry-exec-core/src/trial/commit.rs:54-106`, `110-465`.
3. Record journal entries prior to filesystem mutations, stage symlinks/files in `.dex_stage_*`, rename atomically per entry, set directory permissions bottom-up, `fsync` touched parent dirs, and remove `.dex_journal_*`: `crates/dry-exec-core/src/trial/commit.rs:180-335`.
4. On interrupted commits, call `recover_workspace_journals(ws)` (`crates/dry-exec-core/src/trial/recovery.rs:334`) to replay active journals and clean orphaned `.dex_stage_*` directories.

## If you change this

- **Hits:** `TrialError::CommitFailed` / `WorkspaceConflict` mapping in `crates/dry-exec-c/src/error.rs` & `crates/dry-exec-pyo3/src/lib.rs`, `tests/c/test_libdryexec.c` recovery test, `crates/dry-exec-core/tests/trial_engine_tests.rs`
- **Does not hit:** Process sandbox setup (`isolation/`) or mock HTTP proxy (`delta/network.rs`)

## Surfaces

| Surface | Role |
|---|---|
| `dryexec_trial_commit` / `dryexec_recover_workspace_journals` | C99 explicit commit and startup recovery |
| `NativeTrial.commit` / `recover_workspace_journals` | Python SDK commit & recovery |

## See

- Objects: [commit-and-journal](../objects/trial/commit-and-journal.md), [trial-config-and-handle](../objects/trial/trial-config-and-handle.md)
- Source: `crates/dry-exec-core/src/trial/commit.rs`
