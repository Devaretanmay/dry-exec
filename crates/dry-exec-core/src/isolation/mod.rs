//! Ephemeral execution boundary and kernel isolation module.

pub mod backend;
pub use backend::{BackendRequest, LocalOsBackend, SandboxBackend};

#[cfg(target_os = "linux")]
pub mod landlock;
#[cfg(target_os = "linux")]
pub mod mount;
#[cfg(target_os = "linux")]
pub mod namespace;
#[cfg(target_os = "linux")]
pub mod process;
#[cfg(target_os = "linux")]
pub mod seccomp;

#[cfg(target_os = "linux")]
pub use landlock::{apply_write_containment, landlock_abi, landlock_supported};
#[cfg(target_os = "linux")]
pub use mount::{
    MountConfig, mount_ephemeral_tmpfs, mount_sterile_proc, restrict_root_readonly,
    set_mount_propagation_private,
};
#[cfg(target_os = "linux")]
pub use namespace::{NamespaceFlags, bring_loopback_up, user_namespace_supported};
#[cfg(target_os = "linux")]
pub use process::{
    BoundaryContext, ProcessBoundaryConfig, execute_isolated_process,
    execute_isolated_process_with_inspection,
};
#[cfg(target_os = "linux")]
pub use seccomp::{SeccompFilter, SyscallAction};

#[cfg(target_os = "macos")]
pub mod macos_process;
#[cfg(target_os = "macos")]
pub mod macos_seatbelt;

#[cfg(target_os = "macos")]
pub use macos_process::{
    MacosCommandLimits, MacosCommandOutcome, execute_macos_command,
    execute_macos_command_with_limits, execute_macos_isolated_process,
};
#[cfg(target_os = "macos")]
pub use macos_seatbelt::{SeatbeltConfig, generate_seatbelt_profile, validate_macos_writable_root};
