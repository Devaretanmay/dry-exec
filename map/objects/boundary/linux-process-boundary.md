---
type: object
cluster: boundary
universe: live
status: verified
verified_at: 2026-12-23
verified_commit: 4c529e2
entity: crates/dry-exec-core/src/isolation/process.rs
---

# Linux Process Boundary (`ProcessBoundaryConfig`)

Spawns an isolated Linux child via `clone(2)` with mount, PID/NET/IPC/UTS/user namespaces, read-only root remount, Landlock ABI >= 3 write containment, and `seccomp-bpf` trap interception.

## Why this shape

Kernel mount namespaces alone can be undone by `CAP_SYS_ADMIN` inside the boundary; pairing them with Landlock closes path-resolution writes, while two-phase socketpair synchronization lets the parent capture `T=0` state and map rootless `uid_map`/`gid_map` before child mounts run.

## Shape

- `ProcessBoundaryConfig`, `BoundaryContext`, `execute_isolated_process_with_inspection`: `crates/dry-exec-core/src/isolation/process.rs:131`, `174`, `469`
- `NamespaceFlags` (bits `PID`, `NET`, `MOUNT`, `IPC`, `UTS`, `USER`) & `user_namespace_supported`: `crates/dry-exec-core/src/isolation/namespace.rs:66`, `132`
- `MountConfig`, `restrict_root_readonly`, `mount_ephemeral_tmpfs`, `mount_sterile_proc`: `crates/dry-exec-core/src/isolation/mount.rs:11`, `46`, `77`, `196`
- `landlock_abi`, `landlock_supported`, `apply_write_containment`: `crates/dry-exec-core/src/isolation/landlock.rs:43`, `57`, `145`
- `SeccompFilter`, `SyscallAction`, `CURRENT_AUDIT_ARCH`, x32 check: `crates/dry-exec-core/src/isolation/seccomp.rs:9`, `19`, `39`, `151-167`
- Cross-cutting `read_eintr` / `waitpid_eintr`: `crates/dry-exec-core/src/isolation/process.rs:21`, `44`

Citations: `crates/dry-exec-core/src/isolation/process.rs:131-174`

## Connected to

- **owns:** Child process-group reaping (`-pid` + `waitpid_eintr`) and `SIGINT`/`EINTR` retry wrappers
- **owned-by:** [trial-config-and-handle](../trial/trial-config-and-handle.md) via Linux `execute_isolated_on_platform`
- **joins:** [network-proxy](../delta/network-proxy.md) (`SCM_RIGHTS` loopback listener handoff), [memory-and-pagemap](../delta/memory-and-pagemap.md)
- **looks-like-but-is-not:** [macos-seatbelt-boundary](macos-seatbelt-boundary.md) (Seatbelt profile + `kqueue`, zero user/mount namespaces)

## If you change this

- **Hits:** `TrialConfig::minimum_security_level` validation (`assert_security_level`) in `crates/dry-exec-core/src/trial/runner.rs:63`, `189`, `tests/test_real_execution.py`, `crates/dry-exec-core/tests/loop1_loop2_tests.rs`
- **Does not hit:** macOS Seatbelt execution (`crates/dry-exec-core/src/isolation/macos_process.rs`), `DryexecCapabilities` C struct layout unless `SecurityLevel` variants change

## Surfaces

| Surface | Role |
|---|---|
| `dry-exec-core::trial::runner` | Calls `execute_isolated_process_with_inspection` with `poll` pipe draining |
| `crates/dry-exec-pyo3` | Calls `execute_isolated_process_with_inspection` directly in legacy `execute_isolated_action` (**leftover**) |

## See

- Source: `crates/dry-exec-core/src/isolation/process.rs`
