---
type: object
cluster: delta
universe: leftover
status: verified
verified_at: 2026-12-23
verified_commit: 4c529e2
entity: crates/dry-exec-core/src/delta/pagemap.rs
---

# Memory & Soft-Dirty Pagemap (`AnonymousMemoryRegion`, `scan_dirty_pages`)

Allocates a `MAP_PRIVATE` anonymous region and scans `/proc/[pid]/pagemap` dirty/swapped bits on Linux in $O(P_{\text{dirty}})$ time to extract byte-level `PageMutation` records; skipped on macOS (`Vec::new()`).

## Why this shape

Avoids scanning clean pages when tracking memory mutations in legacy Linux raw-pointer FFI tests; runtime-probed via a forked child `OnceLock` so `/proc/self/clear_refs` never clears the parent process's tracking bits.

## Shape

- `AnonymousMemoryRegion`, `system_page_size`, `clear_soft_dirty_bits`, `read_process_memory`: `crates/dry-exec-core/src/delta/memory.rs:15`, `29`, `127`, `140`
- `scan_dirty_pages`, `compute_slice_deltas`: `crates/dry-exec-core/src/delta/pagemap.rs:82`, `167`
- `PageMutation`: `crates/dry-exec-core/src/delta/types.rs:18`

Citations: `crates/dry-exec-core/src/delta/memory.rs:29`, `crates/dry-exec-core/src/delta/pagemap.rs:82`

## Connected to

- **owns:** `/proc/<pid>/mem` readback and page diffing on Linux
- **owned-by:** `DeltaCoordinator` (`crates/dry-exec-core/src/delta/mod.rs:39`)
- **joins:** [linux-process-boundary](../boundary/linux-process-boundary.md), `tracked_memory_bytes` in [trial-config-and-handle](../trial/trial-config-and-handle.md)
- **looks-like-but-is-not:** `enforced_memory_limit_bytes` (Linux cgroup v2 `memory.max` limit failing closed when unavailable, never `AnonymousMemoryRegion`)

## If you change this

- **Hits:** `crates/dry-exec-core/tests/loop1_loop2_tests.rs`, `RawPageMutationDict` (`python/dry_exec/_dry_exec_ffi.pyi:13`), `python/dry_exec/client.py:95` (credential masking on `memory_mutations`)
- **Does not hit:** `DryexecCapabilities`, macOS Seatbelt trials, filesystem commit/recovery

## Surfaces

| Surface | Role |
|---|---|
| `dry-exec-core::trial::runner` | Allocates region on Linux only when `tracked_memory_bytes > 0` |
| `crates/dry-exec-pyo3` | Legacy non-workspace memory mutation probes (`raw_ptr`) |

## See

- Source: `crates/dry-exec-core/src/delta/pagemap.rs`
