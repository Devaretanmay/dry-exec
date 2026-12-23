---
type: object
cluster: trial
universe: live
status: verified
verified_at: 2026-12-23
verified_commit: 4c529e2
entity: crates/dry-exec-core/src/trial/commit.rs
---

# Commit & Transaction Journal (`apply_workspace_commit`, `TransactionJournal`)

Applies reviewed scratch mutations to `workspace_dir` under an exclusive `flock`, stale-workspace conflict detection, write-ahead hex-encoded journal (`.dex_journal_*`), staged durable renames, and crash recovery.

## Why this shape

Individual POSIX `rename(2)` calls are atomic, but multi-file workspace updates are not; journaling backups and created targets before mutating disk lets interrupted commits restore originals or preserve `.dex_journal_*` under `RecoveryNeeded` if restoration fails.

## Shape

- `WorkspaceFlockGuard::acquire` (temp `dryexec_ws_<hex>.lock` with `O_NOFOLLOW`), `apply_workspace_commit`, `is_replaced_non_dir_ancestor`, `classify_relative_path`, `assert_inside_workspace`: `crates/dry-exec-core/src/trial/commit.rs:54-106`, `110`, `443`, `465`, `512`
- `authorize_commit`, `CommitAuthorization` (`Normal` | `ApproveEscalated`): `crates/dry-exec-core/src/trial/lifecycle.rs:25`, `64`
- `TransactionJournal`, `JournalStatus`, `JournalEntry`, `find_active_journals`, `recover_workspace_journals`, `fsync_dir`: `crates/dry-exec-core/src/trial/recovery.rs:15`, `45`, `58`, `310`, `334`, `359`

Citations: `crates/dry-exec-core/src/trial/commit.rs:110-465`, `crates/dry-exec-core/src/trial/recovery.rs:58-334`

## Connected to

- **owns:** Exclusive `std::env::temp_dir()/dryexec_ws_<hex>.lock` (`WorkspaceFlockGuard`) and `.dex_journal_*` / `.dex_stage_*` lifecycle
- **owned-by:** [trial-config-and-handle](trial-config-and-handle.md) (`TrialHandle::commit` / `commit_with_hook`)
- **joins:** [decision-receipt](decision-receipt.md) (`authorize_commit`), [state-delta-and-fs](../delta/state-delta-and-fs.md) (`FsSnapshot::records` + `baseline_hashes`)
- **looks-like-but-is-not:** Python `Trial._apply_mutations_to_workspace` (`python/dry_exec/client.py`, **leftover** mock-test fallback)

## If you change this

- **Hits:** `dryexec_trial_commit` & `dryexec_recover_workspace_journals` (`crates/dry-exec-c/src/handles.rs:227`, `336`), `PyNativeTrial::commit` & `recover_workspace_journals` (`crates/dry-exec-pyo3/src/lib.rs:173`, `267`), `tests/c/test_libdryexec.c`, `tests/test_cross_language_parity.py`
- **Does not hit:** Read-only dry runs without `commit()`

## Surfaces

| Surface | Role |
|---|---|
| `crates/dry-exec-c` | Exposes `DryexecCommitAuthorization`, `dryexec_trial_commit`, and recovery entrypoint |
| `crates/dry-exec-pyo3` | Delegates `NativeTrial.commit` and `recover_workspace_journals` |

## See

- Source: `crates/dry-exec-core/src/trial/commit.rs`
