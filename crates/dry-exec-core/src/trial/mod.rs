//! Shared workspace trial lifecycle, execution, commit, and crash recovery engine.

pub mod commit;
pub mod config;
pub mod lifecycle;
pub mod recovery;
pub mod runner;

pub use commit::{CommitFaultStage, CommitHook};
pub use config::{
    DEFAULT_AUTO_COMMIT_THRESHOLD, DEFAULT_MAX_MUTATED_BYTES, DEFAULT_MAX_NETWORK_CALLS,
    DEFAULT_STDIO_CAPTURE_BYTES, DEFAULT_TIMEOUT_MS, DEFAULT_TRACKED_MEMORY_BYTES,
    HostCapabilities, ResourceLimits, SecurityLevel, TrialConfig, probe_capabilities,
};
pub use lifecycle::{CommitAuthorization, TrialError, TrialHandle, TrialState, authorize_commit};
pub use recovery::{
    JournalStatus, TransactionJournal, find_active_journals, recover_workspace_journals,
};
pub use runner::run_workspace_trial;
