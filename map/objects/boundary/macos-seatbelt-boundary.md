---
type: object
cluster: boundary
universe: live
status: verified
verified_at: 2026-12-23
verified_commit: 4c529e2
entity: crates/dry-exec-core/src/isolation/macos_process.rs
---

# macOS Seatbelt Boundary (`SeatbeltConfig`)

Applies a generated Sandbox Profile Language (SBPL) deny-default profile via `sandbox_init` in a forked child, confines writes to validated scratch/ephemeral roots, and monitors exit/timeouts with `kqueue`.

## Why this shape

macOS provides neither Linux user namespaces nor unprivileged overlay mounts; SBPL + pre-fork `execve` environment preparation keeps the forked child async-signal-safe while denying writes outside scratch and reads of host credential directories (`$HOME/.ssh`, `.aws`, etc.).

## Shape

- `SeatbeltConfig`, `generate_seatbelt_profile`, `apply_seatbelt_profile_cstr`, `validate_macos_writable_root`: `crates/dry-exec-core/src/isolation/macos_seatbelt.rs:18`, `72`, `177`, `211`
- `MacosCommandLimits`, `MacosCommandOutcome`, `execute_macos_isolated_process`, `execute_macos_command_with_limits`: `crates/dry-exec-core/src/isolation/macos_process.rs:15`, `25`, `220`, `319`

Citations: `crates/dry-exec-core/src/isolation/macos_seatbelt.rs:18-72`, `crates/dry-exec-core/src/isolation/macos_process.rs:319`

## Connected to

- **owns:** `validate_macos_writable_root` (blocks `/`, `/System`, `/etc`, `$HOME`) and SBPL escaping
- **owned-by:** [trial-config-and-handle](../trial/trial-config-and-handle.md) via macOS `execute_isolated_on_platform`
- **joins:** [network-proxy](../delta/network-proxy.md) (`(allow network-outbound (to ip "localhost:<port>"))`)
- **looks-like-but-is-not:** [linux-process-boundary](linux-process-boundary.md) (rejects `rootless = true` on macOS)

## If you change this

- **Hits:** `crates/dry-exec-pyo3/src/lib.rs:94` (`detect_python_runtime_paths`), `tests/test_macos_real_execution.py`, `crates/dry-exec-core/tests/macos_tests.rs`, `crates/dry-exec-c/tests/c_abi_test.rs` (e.g., Xcode shims outside `allowed_read_paths`)
- **Does not hit:** Linux `process.rs`, `seccomp.rs`, `landlock.rs`

## Surfaces

| Surface | Role |
|---|---|
| `dry-exec-core::trial::runner` | Calls `execute_macos_command_with_limits` with extra Python runtime paths when needed |
| `crates/dry-exec-pyo3` | Calls `execute_macos_command` / `execute_macos_isolated_process` in legacy fallback (**leftover**) |

## See

- Source: `crates/dry-exec-core/src/isolation/macos_seatbelt.rs`
