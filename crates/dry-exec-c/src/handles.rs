//! Opaque trial handle lifecycle management and C ABI entrypoints.

use crate::error::{
    DryexecError, DryexecStatus, clear_error_out, path_to_cstring_opt, sanitize_cstring,
    write_error_out,
};
use crate::options::parse_trial_options;
use dry_exec_core::delta::{FsCaptureInfo, FsMutation, InterceptedRequest};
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

pub(crate) struct CByteDeltaView {
    pub offset: usize,
    pub original: Vec<u8>,
    pub mutated: Vec<u8>,
}

pub(crate) struct CFsMutationView {
    pub kind: DryexecFsMutationKind,
    pub path: CString,
    pub mode: u32,
    pub has_mode: bool,
    pub size: u64,
    pub has_size: bool,
    pub is_hazard: bool,
    pub capture: FsCaptureInfo,
    pub has_capture: bool,
    pub deltas: Vec<CByteDeltaView>,
}

pub(crate) struct CNetworkView {
    pub method: CString,
    pub url: CString,
    pub response_status: u16,
    pub request_body: Vec<u8>,
    pub response_body: Vec<u8>,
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
    pub(crate) fs_views: Vec<CFsMutationView>,
    pub(crate) net_views: Vec<CNetworkView>,
    pub(crate) deferred_hazards: usize,
    pub(crate) decision_reason: Option<CString>,
}

impl DryexecTrial {
    pub(crate) fn new(handle: TrialHandle) -> Self {
        let delta = handle.delta();
        let deferred_hazards = delta
            .fs_mutations
            .iter()
            .filter(|m| m.is_deferred_execution_hazard())
            .count();

        let fs_views = delta
            .fs_mutations
            .iter()
            .map(|m| {
                let is_hazard = m.is_deferred_execution_hazard();
                match m {
                    FsMutation::Created { path, mode, size } => CFsMutationView {
                        kind: DryexecFsMutationKind::Created,
                        path: sanitize_cstring(&path.to_string_lossy()),
                        mode: *mode,
                        has_mode: true,
                        size: *size,
                        has_size: true,
                        is_hazard,
                        capture: FsCaptureInfo::default(),
                        has_capture: false,
                        deltas: Vec::new(),
                    },
                    FsMutation::Modified {
                        path,
                        deltas,
                        capture,
                    } => CFsMutationView {
                        kind: DryexecFsMutationKind::Modified,
                        path: sanitize_cstring(&path.to_string_lossy()),
                        mode: 0,
                        has_mode: false,
                        size: capture.mutated_size,
                        has_size: true,
                        is_hazard,
                        capture: capture.clone(),
                        has_capture: true,
                        deltas: deltas
                            .iter()
                            .map(|d| CByteDeltaView {
                                offset: d.offset,
                                original: d.original.clone(),
                                mutated: d.mutated.clone(),
                            })
                            .collect(),
                    },
                    FsMutation::Deleted { path } => CFsMutationView {
                        kind: DryexecFsMutationKind::Deleted,
                        path: sanitize_cstring(&path.to_string_lossy()),
                        mode: 0,
                        has_mode: false,
                        size: 0,
                        has_size: false,
                        is_hazard,
                        capture: FsCaptureInfo::default(),
                        has_capture: false,
                        deltas: Vec::new(),
                    },
                }
            })
            .collect();

        let net_views = delta
            .network_mutations
            .iter()
            .map(|req: &InterceptedRequest| CNetworkView {
                method: sanitize_cstring(&req.method),
                url: sanitize_cstring(&req.url),
                response_status: req.response_status,
                request_body: req.request_body.clone(),
                response_body: req.response_body.clone(),
            })
            .collect();

        let decision_reason = handle.decision().map(|d| sanitize_cstring(&d.reason));

        Self {
            inner: handle,
            fs_views,
            net_views,
            deferred_hazards,
            decision_reason,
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
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        clear_error_out(out_err);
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
            Err(err) => {
                let c_err = DryexecError::from_trial_error(err);
                let code = crate::error::dryexec_error_code(&c_err as *const DryexecError);
                write_error_out(out_err, c_err);
                code
            }
        }
    }));

    match outcome {
        Ok(status) => status,
        Err(_) => {
            write_error_out(
                out_err,
                DryexecError::from_parts(
                    DryexecStatus::InternalError,
                    "Unexpected panic across FFI boundary",
                ),
            );
            DryexecStatus::InternalError
        }
    }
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
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        clear_error_out(out_err);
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
            Err(err) => {
                let c_err = DryexecError::from_trial_error(err);
                let code = crate::error::dryexec_error_code(&c_err as *const DryexecError);
                write_error_out(out_err, c_err);
                code
            }
        }
    }));

    match outcome {
        Ok(status) => status,
        Err(_) => {
            write_error_out(
                out_err,
                DryexecError::from_parts(
                    DryexecStatus::InternalError,
                    "Unexpected panic during commit",
                ),
            );
            DryexecStatus::InternalError
        }
    }
}

/// Discard trial scratch changes without mutating `workspace_dir`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_rollback(
    trial: *mut DryexecTrial,
    out_err: *mut *mut DryexecError,
) -> DryexecStatus {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        clear_error_out(out_err);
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
            Err(err) => {
                let c_err = DryexecError::from_trial_error(err);
                let code = crate::error::dryexec_error_code(&c_err as *const DryexecError);
                write_error_out(out_err, c_err);
                code
            }
        }
    }));

    match outcome {
        Ok(status) => status,
        Err(_) => {
            write_error_out(
                out_err,
                DryexecError::from_parts(
                    DryexecStatus::InternalError,
                    "Unexpected panic during rollback",
                ),
            );
            DryexecStatus::InternalError
        }
    }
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
        match path_to_cstring_opt(path) {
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
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        clear_error_out(out_err);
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
    }));

    match outcome {
        Ok(status) => status,
        Err(_) => {
            write_error_out(
                out_err,
                DryexecError::from_parts(
                    DryexecStatus::InternalError,
                    "Unexpected panic during journal recovery",
                ),
            );
            DryexecStatus::InternalError
        }
    }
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
