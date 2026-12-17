//! C99 embeddable interface (`libdryexec`) for the `dry-exec` deterministic trial engine.

#![cfg_attr(not(test), deny(clippy::unwrap_used))]
// C ABI functions intentionally take raw pointers specified by `dryexec.h`.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

pub mod error;
pub mod handles;
pub mod inspection;
pub mod options;

pub use error::{
    DryexecError, DryexecStatus, dryexec_error_code, dryexec_error_free,
    dryexec_error_instruction_pointer, dryexec_error_message, dryexec_error_recovery_journal_path,
    dryexec_error_syscall_nr,
};
pub use handles::{
    DryexecChoice, DryexecCommitAuthorization, DryexecFsMutationKind, DryexecNoul, DryexecTrial,
    DryexecTrialState, dryexec_recover_workspace_journals, dryexec_string_free,
    dryexec_trial_commit, dryexec_trial_free, dryexec_trial_recovery_journal_path,
    dryexec_trial_rollback, dryexec_trial_run, dryexec_trial_state,
};
pub use inspection::{
    dryexec_trial_decision_choice, dryexec_trial_decision_noul, dryexec_trial_decision_reason,
    dryexec_trial_decision_risk_score, dryexec_trial_deferred_hazards,
    dryexec_trial_duration_nanos, dryexec_trial_exit_code,
    dryexec_trial_fs_mutation_capture_complete, dryexec_trial_fs_mutation_captured_mutated_bytes,
    dryexec_trial_fs_mutation_captured_original_bytes, dryexec_trial_fs_mutation_count,
    dryexec_trial_fs_mutation_delta, dryexec_trial_fs_mutation_delta_count,
    dryexec_trial_fs_mutation_is_hazard, dryexec_trial_fs_mutation_is_truncated,
    dryexec_trial_fs_mutation_kind, dryexec_trial_fs_mutation_mode,
    dryexec_trial_fs_mutation_mutated_sha256, dryexec_trial_fs_mutation_mutated_size,
    dryexec_trial_fs_mutation_original_sha256, dryexec_trial_fs_mutation_original_size,
    dryexec_trial_fs_mutation_path, dryexec_trial_fs_mutation_size, dryexec_trial_network_count,
    dryexec_trial_network_method, dryexec_trial_network_request_body,
    dryexec_trial_network_response_body, dryexec_trial_network_response_status,
    dryexec_trial_network_url, dryexec_trial_schema_breaches, dryexec_trial_stderr,
    dryexec_trial_stderr_truncated, dryexec_trial_stdout, dryexec_trial_stdout_truncated,
    dryexec_trial_total_bytes_mutated,
};
pub use options::{
    DRYEXEC_ABI_VERSION, DRYEXEC_EXPERIMENTAL_ABI, DryexecCapabilities, DryexecMockEndpoint,
    DryexecSecurityLevel, DryexecTrialOptions, dryexec_capabilities, dryexec_trial_options_init,
};

use std::os::raw::c_char;

/// Static NUL-terminated crate version string.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0")
        .as_ptr()
        .cast::<c_char>()
}

/// Return the compiled `DRYEXEC_ABI_VERSION`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_abi_version() -> u32 {
    DRYEXEC_ABI_VERSION
}
