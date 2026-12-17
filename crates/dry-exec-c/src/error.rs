//! Fixed-width status codes and opaque error handle for libdryexec.

use dry_exec_core::trial::TrialError;
use std::ffi::CString;
use std::os::raw::c_char;
use std::path::PathBuf;

/// Fixed-width result codes returned by all `dryexec_*` status functions.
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
    code: DryexecStatus,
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
                    recovery_journal_path: journal_path
                        .as_deref()
                        .map(|p| sanitize_cstring(&p.to_string_lossy())),
                }
            }
        }
    }
}

pub(crate) fn sanitize_cstring(raw: &str) -> CString {
    if !raw.as_bytes().contains(&0)
        && let Ok(cstr) = CString::new(raw)
    {
        return cstr;
    }
    let filtered: Vec<u8> = raw.as_bytes().iter().copied().filter(|&b| b != 0).collect();
    CString::new(filtered).unwrap_or_default()
}

pub(crate) fn write_error_out(out_err: *mut *mut DryexecError, err: DryexecError) {
    if !out_err.is_null() {
        let boxed = Box::new(err);
        unsafe {
            *out_err = Box::into_raw(boxed);
        }
    }
}

pub(crate) fn clear_error_out(out_err: *mut *mut DryexecError) {
    if !out_err.is_null() {
        unsafe {
            *out_err = std::ptr::null_mut();
        }
    }
}

pub(crate) fn path_to_cstring_opt(path: Option<PathBuf>) -> Option<CString> {
    path.map(|p| sanitize_cstring(&p.to_string_lossy()))
}

/// Return the status code carried by `err`, or `DryexecStatus::InvalidArgument` if `err == NULL`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_error_code(err: *const DryexecError) -> DryexecStatus {
    if err.is_null() {
        return DryexecStatus::InvalidArgument;
    }
    unsafe { (*err).code }
}

/// Return a borrowed UTF-8 NUL-terminated error message, or NULL if `err == NULL`.
/// Valid until `dryexec_error_free(err)`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_error_message(err: *const DryexecError) -> *const c_char {
    if err.is_null() {
        return std::ptr::null();
    }
    unsafe { (*err).message.as_ptr() }
}

/// Return the intercepted syscall number when `code == SyscallViolation`, or 0 otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_error_syscall_nr(err: *const DryexecError) -> u32 {
    if err.is_null() {
        return 0;
    }
    unsafe { (*err).syscall_nr }
}

/// Return the instruction pointer when `code == SyscallViolation`, or 0 otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_error_instruction_pointer(err: *const DryexecError) -> u64 {
    if err.is_null() {
        return 0;
    }
    unsafe { (*err).instruction_pointer }
}

/// Return the preserved journal path if commit entered `RecoveryNeeded`, or NULL otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_error_recovery_journal_path(err: *const DryexecError) -> *const c_char {
    if err.is_null() {
        return std::ptr::null();
    }
    let err_ref = unsafe { &*err };
    err_ref
        .recovery_journal_path
        .as_ref()
        .map_or(std::ptr::null(), |s| s.as_ptr())
}

/// Free a `DryexecError` allocated by the library. Passing NULL is a safe no-op.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_error_free(err: *mut DryexecError) {
    if !err.is_null() {
        unsafe {
            drop(Box::from_raw(err));
        }
    }
}
