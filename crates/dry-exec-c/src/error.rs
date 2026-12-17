//! C ABI status codes and opaque error handle for `libdryexec`.

use dry_exec_core::trial::TrialError;
use std::ffi::CString;
use std::os::raw::c_char;
use std::path::Path;

/// C ABI result codes returned by all `dryexec_*` status functions.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryexecStatus {
    Ok = 0,
    InvalidArgument = 1,
    AbiMismatch = 2,
    IsolationSetup = 3,
    SyscallViolation = 4,
    Timeout = 5,
    DeltaComputation = 6,
    EscalationRequired = 7,
    WorkspaceConflict = 8,
    InvalidState = 9,
    CommitFailed = 10,
    RecoveryNeeded = 11,
    InternalError = 255,
}

/// Opaque error object populated on failed `dryexec_*` calls.
///
/// Ownership: allocated by the library and owned by the caller. Release with `dryexec_error_free`.
/// Returned strings remain valid until `dryexec_error_free` is called.
pub struct DryexecError {
    pub(crate) code: DryexecStatus,
    message: CString,
    syscall_nr: u32,
    instruction_pointer: u64,
    recovery_journal_path: Option<CString>,
}

impl DryexecError {
    pub(crate) fn from_parts(code: DryexecStatus, message: impl AsRef<str>) -> Self {
        Self {
            code,
            message: sanitize_cstring(message.as_ref()),
            syscall_nr: 0,
            instruction_pointer: 0,
            recovery_journal_path: None,
        }
    }

    pub(crate) fn from_trial_error(err: TrialError) -> Self {
        match err {
            TrialError::InvalidArgument(msg) => {
                Self::from_parts(DryexecStatus::InvalidArgument, msg)
            }
            TrialError::IsolationSetup(msg) => Self::from_parts(DryexecStatus::IsolationSetup, msg),
            TrialError::SyscallViolation {
                syscall_nr,
                instruction_pointer,
            } => Self {
                code: DryexecStatus::SyscallViolation,
                message: sanitize_cstring(&format!(
                    "Boundary breach intercepted: syscall {syscall_nr} at {instruction_pointer:#x}"
                )),
                syscall_nr,
                instruction_pointer,
                recovery_journal_path: None,
            },
            TrialError::Timeout { timeout_ms } => Self::from_parts(
                DryexecStatus::Timeout,
                format!("Execution timed out after {timeout_ms}ms and process tree was terminated"),
            ),
            TrialError::DeltaComputation(msg) => {
                Self::from_parts(DryexecStatus::DeltaComputation, msg)
            }
            TrialError::EscalationRequired(msg) => {
                Self::from_parts(DryexecStatus::EscalationRequired, msg)
            }
            TrialError::WorkspaceConflict(msg) => {
                Self::from_parts(DryexecStatus::WorkspaceConflict, msg)
            }
            TrialError::InvalidState(msg) => Self::from_parts(DryexecStatus::InvalidState, msg),
            TrialError::CommitFailed {
                reason,
                recovery_needed,
                journal_path,
            } => {
                let code = if recovery_needed {
                    DryexecStatus::RecoveryNeeded
                } else {
                    DryexecStatus::CommitFailed
                };
                Self {
                    code,
                    message: sanitize_cstring(&reason),
                    syscall_nr: 0,
                    instruction_pointer: 0,
                    recovery_journal_path: path_to_cstring_opt(journal_path.as_deref()),
                }
            }
        }
    }
}

pub(crate) fn sanitize_cstring(raw: &str) -> CString {
    CString::new(raw).unwrap_or_else(|_| {
        let filtered: Vec<u8> = raw.as_bytes().iter().copied().filter(|&b| b != 0).collect();
        CString::new(filtered).unwrap_or_default()
    })
}

pub(crate) fn write_trial_error(out_err: *mut *mut DryexecError, err: TrialError) -> DryexecStatus {
    let c_err = DryexecError::from_trial_error(err);
    let code = c_err.code;
    write_error_out(out_err, c_err);
    code
}

pub(crate) fn write_error_out(out_err: *mut *mut DryexecError, err: DryexecError) {
    if !out_err.is_null() {
        let boxed = Box::new(err);
        // SAFETY: Caller supplies a valid writable out-pointer when `out_err` is non-NULL.
        unsafe {
            *out_err = Box::into_raw(boxed);
        }
    }
}

pub(crate) fn clear_error_out(out_err: *mut *mut DryexecError) {
    if !out_err.is_null() {
        // SAFETY: Caller supplies a valid writable out-pointer when `out_err` is non-NULL.
        unsafe {
            *out_err = std::ptr::null_mut();
        }
    }
}

pub(crate) fn path_to_cstring_opt(path: Option<&Path>) -> Option<CString> {
    path.map(|p| sanitize_cstring(&p.to_string_lossy()))
}

/// Return the status code carried by `err`, or `DryexecStatus::InvalidArgument` if `err == NULL`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_error_code(err: *const DryexecError) -> DryexecStatus {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if err.is_null() {
            return DryexecStatus::InvalidArgument;
        }
        // SAFETY: Non-NULL `err` was allocated by `libdryexec` and has not yet been freed.
        unsafe { (*err).code }
    }))
    .unwrap_or(DryexecStatus::InternalError)
}

/// Return a borrowed UTF-8 NUL-terminated error message, or NULL if `err == NULL`.
/// Valid until `dryexec_error_free(err)`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_error_message(err: *const DryexecError) -> *const c_char {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if err.is_null() {
            return std::ptr::null();
        }
        // SAFETY: Non-NULL `err` points to a valid live `DryexecError`.
        unsafe { (*err).message.as_ptr() }
    }))
    .unwrap_or(std::ptr::null())
}

/// Return the intercepted syscall number when `code == SyscallViolation`, or 0 otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_error_syscall_nr(err: *const DryexecError) -> u32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if err.is_null() {
            return 0;
        }
        // SAFETY: Non-NULL `err` points to a valid live `DryexecError`.
        unsafe { (*err).syscall_nr }
    }))
    .unwrap_or(0)
}

/// Return the instruction pointer when `code == SyscallViolation`, or 0 otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_error_instruction_pointer(err: *const DryexecError) -> u64 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if err.is_null() {
            return 0;
        }
        // SAFETY: Non-NULL `err` points to a valid live `DryexecError`.
        unsafe { (*err).instruction_pointer }
    }))
    .unwrap_or(0)
}

/// Return the preserved journal path if commit entered `RecoveryNeeded`, or NULL otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_error_recovery_journal_path(err: *const DryexecError) -> *const c_char {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if err.is_null() {
            return std::ptr::null();
        }
        // SAFETY: Non-NULL `err` points to a valid live `DryexecError`.
        let err_ref = unsafe { &*err };
        err_ref
            .recovery_journal_path
            .as_ref()
            .map_or(std::ptr::null(), |s| s.as_ptr())
    }))
    .unwrap_or(std::ptr::null())
}

/// Free a `DryexecError` allocated by the library. Passing NULL is a safe no-op.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_error_free(err: *mut DryexecError) {
    if !err.is_null() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: Non-NULL `err` was created via `Box::into_raw` and is freed at most once.
            unsafe {
                drop(Box::from_raw(err));
            }
        }));
    }
}
