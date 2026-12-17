//! Opaque trial handle lifecycle management and C ABI entrypoints.

use crate::error::{
    DryexecError, DryexecStatus, clear_error_out, path_to_cstring_opt, sanitize_cstring,
    write_error_out, write_trial_error,
};
use crate::options::parse_trial_options;
use dry_exec_core::delta::InterceptedRequest;
use dry_exec_core::trial::{
    CommitAuthorization, TrialHandle, TrialState, recover_workspace_journals, run_workspace_trial,
};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::Path;

/// Lifecycle states exposed over the C ABI.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryexecTrialState {
    Running = 0,
    PendingReview = 1,
    Committing = 2,
    Committed = 3,
    RolledBack = 4,
    Failed = 5,
    RecoveryNeeded = 6,
}

impl From<TrialState> for DryexecTrialState {
    fn from(state: TrialState) -> Self {
        match state {
            TrialState::Running => Self::Running,
            TrialState::PendingReview => Self::PendingReview,
            TrialState::Committing => Self::Committing,
            TrialState::Committed => Self::Committed,
            TrialState::RolledBack => Self::RolledBack,
            TrialState::Failed => Self::Failed,
            TrialState::RecoveryNeeded => Self::RecoveryNeeded,
        }
    }
}

/// Explicit commit authorization mode for `dryexec_trial_commit`.
///
/// `ApproveEscalated` authorizes high-risk `Allowed + Escalate` receipts only; `Blocked`,
/// `Violated`, and missing decision receipts are never committable through the C API.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryexecCommitAuthorization {
    Normal = 0,
    ApproveEscalated = 1,
}

impl From<DryexecCommitAuthorization> for CommitAuthorization {
    fn from(mode: DryexecCommitAuthorization) -> Self {
        match mode {
            DryexecCommitAuthorization::Normal => CommitAuthorization::Normal,
            DryexecCommitAuthorization::ApproveEscalated => CommitAuthorization::ApproveEscalated,
        }
    }
}

/// Filesystem mutation kind exposed on inspected deltas.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryexecFsMutationKind {
    Invalid = 0,
    Created = 1,
    Modified = 2,
    Deleted = 3,
}

/// System-One decision choice category.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryexecChoice {
    Missing = 0,
    Allowed = 1,
    Blocked = 2,
    Violated = 3,
}

/// System-One escalation routing result.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryexecNoul {
    Missing = 0,
    AutoCommit = 1,
    Escalate = 2,
}

pub(crate) struct CFsStrings {
    pub path: CString,
    pub is_hazard: bool,
}

pub(crate) struct CNetworkStrings {
    pub method: CString,
    pub url: CString,
}

/// Opaque handle to a completed workspace trial awaiting caller inspection and commit/rollback.
///
/// Ownership: allocated by `dryexec_trial_run`; release via `dryexec_trial_free`.
/// Calling `dryexec_trial_free` on a `PendingReview` handle automatically rolls back scratch state.
/// Thread safety: read inspection getters require synchronization against `dryexec_trial_free`;
/// concurrent mutating transitions (`commit`/`rollback`) detect in-progress commits and reject
/// invalid state transitions with `DryexecStatus::InvalidState`.
pub struct DryexecTrial {
    pub(crate) inner: TrialHandle,
    pub(crate) fs_strings: Vec<CFsStrings>,
    pub(crate) net_strings: Vec<CNetworkStrings>,
    pub(crate) deferred_hazards: usize,
    pub(crate) decision_reason: Option<CString>,
}

impl DryexecTrial {
    pub(crate) fn new(handle: TrialHandle) -> Self {
        let delta = handle.delta();
        let mut deferred_hazards = 0usize;
        let fs_strings = delta
            .fs_mutations
            .iter()
            .map(|m| {
                let is_hazard = m.is_deferred_execution_hazard();
                if is_hazard {
                    deferred_hazards += 1;
                }
                CFsStrings {
                    path: sanitize_cstring(&m.path().to_string_lossy()),
                    is_hazard,
                }
            })
            .collect();

        let net_strings = delta
            .network_mutations
            .iter()
            .map(|req: &InterceptedRequest| CNetworkStrings {
                method: sanitize_cstring(&req.method),
                url: sanitize_cstring(&req.url),
            })
            .collect();

        let decision_reason = handle.decision().map(|d| sanitize_cstring(&d.reason));

        Self {
            inner: handle,
            fs_strings,
            net_strings,
            deferred_hazards,
            decision_reason,
        }
    }
}

fn ffi_status(
    out_err: *mut *mut DryexecError,
    panic_msg: &str,
    f: impl FnOnce() -> DryexecStatus,
) -> DryexecStatus {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        clear_error_out(out_err);
        f()
    })) {
        Ok(status) => status,
        Err(_) => {
            write_error_out(
                out_err,
                DryexecError::from_parts(DryexecStatus::InternalError, panic_msg),
            );
            DryexecStatus::InternalError
        }
    }
}

/// Run an isolated command in a temporary clone of `workspace_dir` (or empty scratch root).
///
/// On `DryexecStatus::Ok`, writes a heap-allocated handle to `*out_trial`; release it with
/// `dryexec_trial_free`. Original `workspace_dir` remains untouched until `dryexec_trial_commit`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_run(
    opts: *const crate::options::DryexecTrialOptions,
    out_trial: *mut *mut DryexecTrial,
    out_err: *mut *mut DryexecError,
) -> DryexecStatus {
    ffi_status(out_err, "Unexpected panic across FFI boundary", || {
        if out_trial.is_null() {
            write_error_out(
                out_err,
                DryexecError::from_parts(
                    DryexecStatus::InvalidArgument,
                    "out_trial must not be NULL",
                ),
            );
            return DryexecStatus::InvalidArgument;
        }
        // SAFETY: `out_trial` was validated non-NULL on entry.
        unsafe {
            *out_trial = std::ptr::null_mut();
        }

        let cfg = match parse_trial_options(opts, out_err) {
            Ok(c) => c,
            Err(status) => return status,
        };

        match run_workspace_trial(&cfg) {
            Ok(handle) => {
                let c_trial = Box::new(DryexecTrial::new(handle));
                // SAFETY: `out_trial` was validated non-NULL on entry.
                unsafe {
                    *out_trial = Box::into_raw(c_trial);
                }
                DryexecStatus::Ok
            }
            Err(err) => write_trial_error(out_err, err),
        }
    })
}

/// Commit staged workspace changes using journaled recovery semantics and authorization checks.
///
/// `authorization` must be `DRYEXEC_COMMIT_AUTHORIZATION_NORMAL` (`0`) or
/// `DRYEXEC_COMMIT_AUTHORIZATION_APPROVE_ESCALATED` (`1`).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_commit(
    trial: *mut DryexecTrial,
    authorization: u32,
    out_err: *mut *mut DryexecError,
) -> DryexecStatus {
    ffi_status(out_err, "Unexpected panic during commit", || {
        if trial.is_null() {
            write_error_out(
                out_err,
                DryexecError::from_parts(DryexecStatus::InvalidArgument, "trial must not be NULL"),
            );
            return DryexecStatus::InvalidArgument;
        }
        let auth = match authorization {
            0 => DryexecCommitAuthorization::Normal,
            1 => DryexecCommitAuthorization::ApproveEscalated,
            other => {
                write_error_out(
                    out_err,
                    DryexecError::from_parts(
                        DryexecStatus::InvalidArgument,
                        format!("Invalid commit authorization code: {other}"),
                    ),
                );
                return DryexecStatus::InvalidArgument;
            }
        };
        // SAFETY: Non-NULL `trial` points to an initialized `DryexecTrial` handle owned by caller.
        let trial_ref = unsafe { &*trial };
        match trial_ref.inner.commit(auth.into()) {
            Ok(()) => DryexecStatus::Ok,
            Err(err) => write_trial_error(out_err, err),
        }
    })
}

/// Discard trial scratch changes without mutating `workspace_dir`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_rollback(
    trial: *mut DryexecTrial,
    out_err: *mut *mut DryexecError,
) -> DryexecStatus {
    ffi_status(out_err, "Unexpected panic during rollback", || {
        if trial.is_null() {
            write_error_out(
                out_err,
                DryexecError::from_parts(DryexecStatus::InvalidArgument, "trial must not be NULL"),
            );
            return DryexecStatus::InvalidArgument;
        }
        // SAFETY: Non-NULL `trial` points to a valid `DryexecTrial` handle.
        let trial_ref = unsafe { &*trial };
        match trial_ref.inner.rollback() {
            Ok(()) => DryexecStatus::Ok,
            Err(err) => write_trial_error(out_err, err),
        }
    })
}

/// Return current trial lifecycle state, or `DryexecTrialState::Failed` if `trial == NULL`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_state(trial: *const DryexecTrial) -> DryexecTrialState {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if trial.is_null() {
            return DryexecTrialState::Failed;
        }
        // SAFETY: Non-NULL `trial` points to a valid live `DryexecTrial`.
        let trial_ref = unsafe { &*trial };
        trial_ref.inner.state().into()
    }))
    .unwrap_or(DryexecTrialState::Failed)
}

/// Return a newly allocated recovery journal path string if `state == RecoveryNeeded`, else NULL.
/// Free non-NULL returns with `dryexec_string_free`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_recovery_journal_path(trial: *const DryexecTrial) -> *mut c_char {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if trial.is_null() {
            return std::ptr::null_mut();
        }
        // SAFETY: Non-NULL `trial` points to a valid live `DryexecTrial`.
        let trial_ref = unsafe { &*trial };
        let path = trial_ref.inner.recovery_journal_path();
        match path_to_cstring_opt(path.as_deref()) {
            Some(cstr) => cstr.into_raw(),
            None => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Free a string returned by `dryexec_*` string-allocating helpers. NULL is a no-op.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_string_free(s: *mut c_char) {
    if !s.is_null() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: Non-NULL `s` was allocated via `CString::into_raw` by `libdryexec`.
            unsafe {
                drop(CString::from_raw(s));
            }
        }));
    }
}

/// Recover any interrupted commit journals left inside `workspace_dir`.
///
/// Sets `*out_recovered_count` (when non-NULL) to the number of recovered journals.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_recover_workspace_journals(
    workspace_dir: *const c_char,
    out_recovered_count: *mut usize,
    out_err: *mut *mut DryexecError,
) -> DryexecStatus {
    ffi_status(out_err, "Unexpected panic during journal recovery", || {
        if !out_recovered_count.is_null() {
            // SAFETY: Non-NULL `out_recovered_count` is a valid writable pointer.
            unsafe {
                *out_recovered_count = 0;
            }
        }
        if workspace_dir.is_null() {
            write_error_out(
                out_err,
                DryexecError::from_parts(
                    DryexecStatus::InvalidArgument,
                    "workspace_dir must not be NULL",
                ),
            );
            return DryexecStatus::InvalidArgument;
        }
        // SAFETY: Non-NULL `workspace_dir` is a valid NUL-terminated C string.
        let ws_str = match unsafe { CStr::from_ptr(workspace_dir) }.to_str() {
            Ok(s) => s,
            Err(e) => {
                write_error_out(
                    out_err,
                    DryexecError::from_parts(
                        DryexecStatus::InvalidArgument,
                        format!("workspace_dir invalid UTF-8: {e}"),
                    ),
                );
                return DryexecStatus::InvalidArgument;
            }
        };
        match recover_workspace_journals(Path::new(ws_str)) {
            Ok(count) => {
                if !out_recovered_count.is_null() {
                    // SAFETY: Non-NULL `out_recovered_count` is a valid writable pointer.
                    unsafe {
                        *out_recovered_count = count;
                    }
                }
                DryexecStatus::Ok
            }
            Err(msg) => {
                write_error_out(
                    out_err,
                    DryexecError::from_parts(DryexecStatus::RecoveryNeeded, msg),
                );
                DryexecStatus::RecoveryNeeded
            }
        }
    })
}

/// Release a `DryexecTrial` handle. Passing NULL is a safe no-op.
///
/// Any `PendingReview` scratch directory is discarded automatically. Preserved journals for
/// `RecoveryNeeded` trials remain on disk.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_free(trial: *mut DryexecTrial) {
    if !trial.is_null() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: Non-NULL `trial` was created via `Box::into_raw` and is freed once.
            unsafe {
                drop(Box::from_raw(trial));
            }
        }));
    }
}
