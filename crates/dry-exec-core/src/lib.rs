//! dry-exec: Ephemeral execution boundary primitive and deterministic state delta engine.

#![cfg_attr(not(test), deny(clippy::unwrap_used))]

#[cfg(all(not(target_os = "linux"), not(target_os = "macos")))]
compile_error!(
    "dry-exec requires Linux kernel primitives (namespaces, seccomp-bpf, soft-dirty pagemap) or macOS kernel primitives (Seatbelt, APFS clonefile)."
);

pub mod decision;
pub mod delta;
pub mod error;
pub mod isolation;
pub mod trial;

pub use decision::{
    Choice, DecisionReceipt, DeltaSummary, Environment, Noul, Score, evaluate, evaluate_with_neural,
};
pub use delta::{
    AnonymousMemoryRegion, ByteDelta, DeltaCoordinator, FsCaptureInfo, FsMutation,
    InterceptedRequest, MAX_DIFF_CAPTURE_BYTES, MockResponse, NetworkBoundary, NetworkMockSchema,
    PageMutation, StateDelta, TransparentProxy, clone_directory,
};
pub use error::{BoundaryExitStatus, DeltaError, IsolationError};
pub use trial::{
    CommitAuthorization, HostCapabilities, ResourceLimits, SecurityLevel, TrialConfig, TrialError,
    TrialHandle, TrialState, probe_capabilities, recover_workspace_journals, run_workspace_trial,
};

#[cfg(target_os = "linux")]
pub use isolation::{
    BoundaryContext, MountConfig, NamespaceFlags, ProcessBoundaryConfig, SeccompFilter,
    SyscallAction, execute_isolated_process, execute_isolated_process_with_inspection,
};

#[cfg(target_os = "macos")]
pub use delta::{apfs_clone_directory, compute_macos_fs_delta};
#[cfg(target_os = "macos")]
pub use isolation::{
    SeatbeltConfig, apply_seatbelt_profile, execute_macos_isolated_process,
    generate_seatbelt_profile,
};
