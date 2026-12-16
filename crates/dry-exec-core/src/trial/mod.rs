//! Shared workspace trial lifecycle, execution, commit, and crash recovery engine.

pub mod commit;
pub mod config;
pub mod lifecycle;
pub mod recovery;
pub mod runner;

pub use commit::{CommitFaultStage, CommitHook};
pub use config::{
    probe_capabilities, HostCapabilities, ResourceLimits, SecurityLevel, TrialConfig,
    DEFAULT_AUTO_COMMIT_THRESHOLD, DEFAULT_MAX_MUTATED_BYTES, DEFAULT_MAX_NETWORK_CALLS,
    DEFAULT_STDIO_CAPTURE_BYTES, DEFAULT_TIMEOUT_MS, DEFAULT_TRACKED_MEMORY_BYTES,
};
pub use lifecycle::{authorize_commit, CommitAuthorization, TrialError, TrialHandle, TrialState};
pub use recovery::{
    find_active_journals, recover_workspace_journals, JournalStatus, TransactionJournal,
};
pub use runner::run_workspace_trial;
