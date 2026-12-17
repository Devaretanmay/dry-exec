//! Borrowed inspection getters over captured trial deltas and System-One receipts.
//!
//! Lifetime: all returned pointers borrow directly from `trial` and remain valid until
//! `dryexec_trial_free(trial)`. Callers must never free returned pointers.
//! Invalid index behavior: out-of-range indices return 0, false, `Invalid`, or NULL and zero
//! any output lengths.

use crate::handles::{DryexecChoice, DryexecFsMutationKind, DryexecNoul, DryexecTrial};
use dry_exec_core::decision::{Choice, Noul};
use std::os::raw::c_char;

fn with_trial<R>(trial: *const DryexecTrial, default: R, f: impl FnOnce(&DryexecTrial) -> R) -> R {
    if trial.is_null() {
        default
    } else {
        let trial_ref = unsafe { &*trial };
        f(trial_ref)
    }
}

fn borrowed_bytes(buf: &[u8], out_len: *mut usize) -> *const u8 {
    if !out_len.is_null() {
        unsafe {
            *out_len = buf.len();
        }
    }
    if buf.is_empty() {
        std::ptr::null()
    } else {
        buf.as_ptr()
    }
}

/// Command exit code returned inside the sandbox (`-1` if `trial == NULL`).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_exit_code(trial: *const DryexecTrial) -> i32 {
    with_trial(trial, -1, |t| t.inner.delta().exit_code)
}

/// Borrowed captured stdout bytes (valid until `dryexec_trial_free`). Sets `*out_len`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_stdout(
    trial: *const DryexecTrial,
    out_len: *mut usize,
) -> *const u8 {
    with_trial(trial, std::ptr::null(), |t| {
        borrowed_bytes(&t.inner.delta().stdout, out_len)
    })
}

/// Whether captured stdout exceeded `max_stdout_bytes` and was truncated.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_stdout_truncated(trial: *const DryexecTrial) -> bool {
    with_trial(trial, false, |t| t.inner.delta().stdout_truncated)
}

/// Borrowed captured stderr bytes (valid until `dryexec_trial_free`). Sets `*out_len`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_stderr(
    trial: *const DryexecTrial,
    out_len: *mut usize,
) -> *const u8 {
    with_trial(trial, std::ptr::null(), |t| {
        borrowed_bytes(&t.inner.delta().stderr, out_len)
    })
}

/// Whether captured stderr exceeded `max_stderr_bytes` and was truncated.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_stderr_truncated(trial: *const DryexecTrial) -> bool {
    with_trial(trial, false, |t| t.inner.delta().stderr_truncated)
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_duration_nanos(trial: *const DryexecTrial) -> u64 {
    with_trial(trial, 0, |t| t.inner.delta().duration_nanos)
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_total_bytes_mutated(trial: *const DryexecTrial) -> u64 {
    with_trial(trial, 0, |t| t.inner.delta().total_bytes_mutated as u64)
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_schema_breaches(trial: *const DryexecTrial) -> usize {
    with_trial(trial, 0, |t| t.inner.delta().schema_breaches)
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_deferred_hazards(trial: *const DryexecTrial) -> usize {
    with_trial(trial, 0, |t| t.deferred_hazards)
}

/// Number of filesystem mutations recorded for this trial.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_count(trial: *const DryexecTrial) -> usize {
    with_trial(trial, 0, |t| t.fs_views.len())
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_kind(
    trial: *const DryexecTrial,
    index: usize,
) -> DryexecFsMutationKind {
    with_trial(trial, DryexecFsMutationKind::Invalid, |t| {
        t.fs_views
            .get(index)
            .map_or(DryexecFsMutationKind::Invalid, |v| v.kind)
    })
}

/// Borrowed UTF-8 relative path for `fs_mutations[index]`, or NULL if out of range.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_path(
    trial: *const DryexecTrial,
    index: usize,
) -> *const c_char {
    with_trial(trial, std::ptr::null(), |t| {
        t.fs_views
            .get(index)
            .map_or(std::ptr::null(), |v| v.path.as_ptr())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_is_hazard(
    trial: *const DryexecTrial,
    index: usize,
) -> bool {
    with_trial(trial, false, |t| {
        t.fs_views.get(index).is_some_and(|v| v.is_hazard)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_mode(
    trial: *const DryexecTrial,
    index: usize,
    out_mode: *mut u32,
) -> bool {
    with_trial(trial, false, |t| match t.fs_views.get(index) {
        Some(v) if v.has_mode => {
            if !out_mode.is_null() {
                unsafe {
                    *out_mode = v.mode;
                }
            }
            true
        }
        _ => false,
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_size(
    trial: *const DryexecTrial,
    index: usize,
    out_size: *mut u64,
) -> bool {
    with_trial(trial, false, |t| match t.fs_views.get(index) {
        Some(v) if v.has_size => {
            if !out_size.is_null() {
                unsafe {
                    *out_size = v.size;
                }
            }
            true
        }
        _ => false,
    })
}

/// Original baseline file size in bytes (only valid when `kind == Modified`).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_original_size(
    trial: *const DryexecTrial,
    index: usize,
) -> u64 {
    with_trial(trial, 0, |t| {
        t.fs_views
            .get(index)
            .filter(|v| v.has_capture)
            .map_or(0, |v| v.capture.original_size)
    })
}

/// Post-execution mutated file size in bytes (or created size for `Created`).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_mutated_size(
    trial: *const DryexecTrial,
    index: usize,
) -> u64 {
    with_trial(trial, 0, |t| match t.fs_views.get(index) {
        Some(v) if v.has_capture => v.capture.mutated_size,
        Some(v) if v.has_size => v.size,
        _ => 0,
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_captured_original_bytes(
    trial: *const DryexecTrial,
    index: usize,
) -> usize {
    with_trial(trial, 0, |t| {
        t.fs_views
            .get(index)
            .filter(|v| v.has_capture)
            .map_or(0, |v| v.capture.captured_original_bytes)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_captured_mutated_bytes(
    trial: *const DryexecTrial,
    index: usize,
) -> usize {
    with_trial(trial, 0, |t| {
        t.fs_views
            .get(index)
            .filter(|v| v.has_capture)
            .map_or(0, |v| v.capture.captured_mutated_bytes)
    })
}

/// Returns `true` only when both baseline and mutated byte payloads were captured completely.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_capture_complete(
    trial: *const DryexecTrial,
    index: usize,
) -> bool {
    with_trial(trial, false, |t| {
        t.fs_views
            .get(index)
            .filter(|v| v.has_capture)
            .is_some_and(|v| v.capture.capture_complete)
    })
}

/// Returns `true` when captured byte deltas were truncated by `max_capture_bytes`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_is_truncated(
    trial: *const DryexecTrial,
    index: usize,
) -> bool {
    with_trial(trial, false, |t| {
        t.fs_views
            .get(index)
            .filter(|v| v.has_capture)
            .is_some_and(|v| v.capture.truncated)
    })
}

/// Copy the 32-byte full-file baseline SHA-256 digest into `out_sha256` if available.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_original_sha256(
    trial: *const DryexecTrial,
    index: usize,
    out_sha256: *mut u8,
) -> bool {
    with_trial(trial, false, |t| {
        match t
            .fs_views
            .get(index)
            .filter(|v| v.has_capture)
            .and_then(|v| v.capture.original_sha256)
        {
            Some(digest) => {
                if !out_sha256.is_null() {
                    unsafe {
                        std::ptr::copy_nonoverlapping(digest.as_ptr(), out_sha256, 32);
                    }
                }
                true
            }
            None => false,
        }
    })
}

/// Copy the 32-byte full-file mutated SHA-256 digest into `out_sha256` if available.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_mutated_sha256(
    trial: *const DryexecTrial,
    index: usize,
    out_sha256: *mut u8,
) -> bool {
    with_trial(trial, false, |t| {
        match t
            .fs_views
            .get(index)
            .filter(|v| v.has_capture)
            .and_then(|v| v.capture.mutated_sha256)
        {
            Some(digest) => {
                if !out_sha256.is_null() {
                    unsafe {
                        std::ptr::copy_nonoverlapping(digest.as_ptr(), out_sha256, 32);
                    }
                }
                true
            }
            None => false,
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_delta_count(
    trial: *const DryexecTrial,
    fs_index: usize,
) -> usize {
    with_trial(trial, 0, |t| {
        t.fs_views.get(fs_index).map_or(0, |v| v.deltas.len())
    })
}

/// Access a captured byte-delta window for `fs_mutations[fs_index]`. Returned buffers are borrowed
/// from `trial`. Returns `false` if any index is invalid.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_delta(
    trial: *const DryexecTrial,
    fs_index: usize,
    delta_index: usize,
    out_offset: *mut usize,
    out_original: *mut *const u8,
    out_original_len: *mut usize,
    out_mutated: *mut *const u8,
    out_mutated_len: *mut usize,
) -> bool {
    with_trial(trial, false, |t| {
        let delta_opt = t
            .fs_views
            .get(fs_index)
            .and_then(|v| v.deltas.get(delta_index));
        let Some(delta) = delta_opt else {
            if !out_offset.is_null() {
                unsafe {
                    *out_offset = 0;
                }
            }
            if !out_original.is_null() {
                unsafe {
                    *out_original = std::ptr::null();
                }
            }
            if !out_original_len.is_null() {
                unsafe {
                    *out_original_len = 0;
                }
            }
            if !out_mutated.is_null() {
                unsafe {
                    *out_mutated = std::ptr::null();
                }
            }
            if !out_mutated_len.is_null() {
                unsafe {
                    *out_mutated_len = 0;
                }
            }
            return false;
        };

        if !out_offset.is_null() {
            unsafe {
                *out_offset = delta.offset;
            }
        }
        if !out_original.is_null() {
            let ptr = borrowed_bytes(&delta.original, out_original_len);
            unsafe {
                *out_original = ptr;
            }
        } else if !out_original_len.is_null() {
            unsafe {
                *out_original_len = delta.original.len();
            }
        }
        if !out_mutated.is_null() {
            let ptr = borrowed_bytes(&delta.mutated, out_mutated_len);
            unsafe {
                *out_mutated = ptr;
            }
        } else if !out_mutated_len.is_null() {
            unsafe {
                *out_mutated_len = delta.mutated.len();
            }
        }
        true
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_network_count(trial: *const DryexecTrial) -> usize {
    with_trial(trial, 0, |t| t.net_views.len())
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_network_method(
    trial: *const DryexecTrial,
    index: usize,
) -> *const c_char {
    with_trial(trial, std::ptr::null(), |t| {
        t.net_views
            .get(index)
            .map_or(std::ptr::null(), |n| n.method.as_ptr())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_network_url(
    trial: *const DryexecTrial,
    index: usize,
) -> *const c_char {
    with_trial(trial, std::ptr::null(), |t| {
        t.net_views
            .get(index)
            .map_or(std::ptr::null(), |n| n.url.as_ptr())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_network_response_status(
    trial: *const DryexecTrial,
    index: usize,
) -> u16 {
    with_trial(trial, 0, |t| {
        t.net_views.get(index).map_or(0, |n| n.response_status)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_network_request_body(
    trial: *const DryexecTrial,
    index: usize,
    out_len: *mut usize,
) -> *const u8 {
    with_trial(trial, borrowed_bytes(&[], out_len), |t| {
        match t.net_views.get(index) {
            Some(v) => borrowed_bytes(&v.request_body, out_len),
            None => borrowed_bytes(&[], out_len),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_network_response_body(
    trial: *const DryexecTrial,
    index: usize,
    out_len: *mut usize,
) -> *const u8 {
    with_trial(trial, borrowed_bytes(&[], out_len), |t| {
        match t.net_views.get(index) {
            Some(v) => borrowed_bytes(&v.response_body, out_len),
            None => borrowed_bytes(&[], out_len),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_decision_choice(trial: *const DryexecTrial) -> DryexecChoice {
    with_trial(trial, DryexecChoice::Missing, |t| {
        match t.inner.decision().map(|d| d.choice) {
            Some(Choice::Allowed) => DryexecChoice::Allowed,
            Some(Choice::Blocked) => DryexecChoice::Blocked,
            Some(Choice::Violated) => DryexecChoice::Violated,
            None => DryexecChoice::Missing,
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_decision_noul(trial: *const DryexecTrial) -> DryexecNoul {
    with_trial(trial, DryexecNoul::Missing, |t| {
        match t.inner.decision().map(|d| d.noul_trigger) {
            Some(Noul::AutoCommit) => DryexecNoul::AutoCommit,
            Some(Noul::Escalate) => DryexecNoul::Escalate,
            None => DryexecNoul::Missing,
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_decision_risk_score(trial: *const DryexecTrial) -> f32 {
    with_trial(trial, 1.0, |t| {
        t.inner.decision().map_or(1.0, |d| d.risk_score.value())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_decision_reason(trial: *const DryexecTrial) -> *const c_char {
    with_trial(trial, std::ptr::null(), |t| {
        t.decision_reason
            .as_ref()
            .map_or(std::ptr::null(), |s| s.as_ptr())
    })
}
