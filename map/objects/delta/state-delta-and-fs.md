---
type: object
cluster: delta
universe: live
status: verified
verified_at: 2026-12-23
verified_commit: 4c529e2
entity: crates/dry-exec-core/src/delta/types.rs
---

# State Delta & Filesystem Diff (`StateDelta`, `FsSnapshot`)

Captures pre/post execution state into an immutable `StateDelta` holding bounded filesystem mutations (`FsMutation`, `FsCaptureInfo`), network calls, memory page diffs, stdio capture, exit status, and timing.

## Why this shape

`FsSnapshot` uses `O_NOFOLLOW` single-pass hashing (`ring` SHA-256) and bounded prefix byte capture (`MAX_DIFF_CAPTURE_BYTES` = 8 MiB default or `max_capture_bytes`) so large files never exhaust memory and completeness/truncation are reported explicitly alongside full-file SHA-256 digests.

## Shape

- `StateDelta`, `FsMutation`, `FsCaptureInfo`, `ByteDelta`: `crates/dry-exec-core/src/delta/types.rs:7`, `29`, `50`, `129`
- `FsSnapshot`, `InodeRecord`, `MAX_DIFF_CAPTURE_BYTES`: `crates/dry-exec-core/src/delta/fs.rs:22`, `26`, `36`
- `Sha256`, `sha256_file`, `hex_encode`, `hex_decode`: `crates/dry-exec-core/src/delta/digest.rs:9`, `35`, `51`, `62`
- `clone_directory` & `apfs_clone_directory`: `crates/dry-exec-core/src/delta/clone.rs:99`, `166`, `crates/dry-exec-core/src/delta/macos_fs.rs:29`
- `DeltaCoordinator`: `crates/dry-exec-core/src/delta/mod.rs:39`

Citations: `crates/dry-exec-core/src/delta/types.rs:29-129`, `crates/dry-exec-core/src/delta/fs.rs:22-36`

## Connected to

- **owns:** Deferred execution hazard classification (`.git/hooks/`, shell profiles, `.pth` files) and `O_NONBLOCK` FIFO skipping
- **owned-by:** [trial-config-and-handle](../trial/trial-config-and-handle.md) (`TrialHandle`)
- **joins:** [decision-receipt](../trial/decision-receipt.md) (`DeltaSummary`), [commit-and-journal](../trial/commit-and-journal.md) (`FsSnapshot::records`)
- **looks-like-but-is-not:** Python `models.StateDelta` (`python/dry_exec/models.py:132`, deserialized projection)

## If you change this

- **Hits:** [libdryexec-c-abi](../bindings/libdryexec-c-abi.md) (`inspection.rs` getters + `include/dryexec.h`), [pyo3-ffi-bridge](../bindings/pyo3-ffi-bridge.md) (`delta_to_pydict` & `_dry_exec_ffi.pyi`), [decision-receipt](../trial/decision-receipt.md) (`DeltaSummary`)
- **Does not hit:** Sandbox syscall setup (`isolation/seccomp.rs`)

## Surfaces

| Surface | Role |
|---|---|
| `dry-exec-c::inspection` | Borrows byte slices, digests, and truncation metadata until `dryexec_trial_free` |
| `dry-exec-pyo3` | Serializes `StateDelta` to `RawStateDeltaDict` via `delta_to_pydict` |

## See

- Source: `crates/dry-exec-core/src/delta/types.rs`
