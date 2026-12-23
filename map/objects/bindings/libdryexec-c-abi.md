---
type: object
cluster: bindings
universe: live
status: verified
verified_at: 2026-12-23
verified_commit: 4c529e2
entity: crates/dry-exec-c/src/lib.rs
---

# C99 Embeddable ABI (`libdryexec`, `include/dryexec.h`)

Standalone C99 interface (`cdylib`, `staticlib`, `rlib`) exposing size-checked options, opaque `DryexecTrial` handles, borrowed slice inspection, explicit commit authorization, and structured `DryexecError` reporting with zero Python dependency.

## Why this shape

`DRYEXEC_ABI_VERSION` + `struct_size` validation (`RawTrialOptions`, `DryexecCapabilities { reserved }`, `DryexecMockEndpoint`) prevent silent layout skew across separately compiled C/C++ callers, while `cbindgen` keeps [include/dryexec.h](../../../include/dryexec.h) synchronized via CI diff checks.

## Shape

- Version & capabilities (`dryexec_version`, `dryexec_abi_version`, `DryexecCapabilities`, `DryexecTrialOptions`, `DryexecMockEndpoint`, `dryexec_trial_options_init`, `dryexec_capabilities`): `crates/dry-exec-c/src/lib.rs:50`, `58`; `crates/dry-exec-c/src/options.rs:60`, `73`, `93`, `198`, `225`
- Lifecycle (`DryexecTrial`, `DryexecTrialState`, `DryexecCommitAuthorization`, `dryexec_trial_run`, `dryexec_trial_commit`, `dryexec_trial_rollback`, `dryexec_recover_workspace_journals`, `dryexec_trial_free`): `crates/dry-exec-c/src/handles.rs:19`, `49`, `109`, `182`, `227`, `265`, `336`, `398`
- Inspection (`dryexec_trial_*` borrowed pointers valid until `dryexec_trial_free`): `crates/dry-exec-c/src/inspection.rs:55-518`
- Errors (`DryexecStatus`, `DryexecError`, `dryexec_error_*`): `crates/dry-exec-c/src/error.rs:11`, `31`, `143-213`
- Packaging: `crates/dry-exec-c/dryexec.pc.in`, `include/dryexec.h`

Citations: `crates/dry-exec-c/src/options.rs:60-225`, `crates/dry-exec-c/src/handles.rs:182-398`

## Connected to

- **owns:** `DryexecTrial` handle memory, `CString` caches (`CFsStrings`, `CNetworkStrings`), and `DryexecError` allocations
- **owned-by:** External C/C++/Swift/Go embedders (`release.yml` tarballs + `dryexec.pc`)
- **joins:** [trial-config-and-handle](../trial/trial-config-and-handle.md), [commit-and-journal](../trial/commit-and-journal.md)
- **looks-like-but-is-not:** [pyo3-ffi-bridge](pyo3-ffi-bridge.md) (`_dry_exec_ffi` for Python only)

## If you change this

- **Hits:** `include/dryexec.h` (`cbindgen` regeneration required), `scripts/test-c.sh`, `tests/c/test_libdryexec.c`, `examples/c/workspace_trial.c`, `crates/dry-exec-c/tests/c_abi_test.rs`, `.github/workflows/release.yml`
- **Does not hit:** `python/dry_exec/`, `crates/dry-exec-pyo3/`

## Surfaces

| Surface | Role |
|---|---|
| `scripts/test-c.sh` | Verifies `cbindgen` zero-diff, C99 dynamic/static suites, C++17 compilation, and zero Python symbol linkage |
| `.github/workflows/release.yml` | Builds release tarballs with substituted `dryexec.pc` |

## See

- Source: `crates/dry-exec-c/src/handles.rs`
- Public header: `include/dryexec.h`
