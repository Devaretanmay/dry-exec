//! Borrowed inspection getters over captured trial deltas and System-One receipts.
//!
//! Lifetime: all returned pointers borrow directly from `trial` and remain valid until
//! `dryexec_trial_free(trial)`. Callers must never free returned pointers.
//! Invalid index behavior: out-of-range indices return 0, false, `Invalid`, or NULL and zero
//! any output lengths.

use crate::handles::{DryexecChoice, DryexecFsMutationKind, DryexecNoul, DryexecTrial};
use dry_exec_core::decision::{Choice, Noul};
use dry_exec_core::delta::{FsCaptureInfo, FsMutation};
use std::os::raw::c_char;

fn with_trial<R: Copy>(
    trial: *const DryexecTrial,
    default: R,
    f: impl FnOnce(&DryexecTrial) -> R,
) -> R {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if trial.is_null() {
            default
        } else {
            // SAFETY: Caller supplies a valid live `DryexecTrial` pointer when non-NULL.
            let trial_ref = unsafe { &*trial };
            f(trial_ref)
        }
    }))
    .unwrap_or(default)
}

fn borrowed_bytes(buf: &[u8], out_len: *mut usize) -> *const u8 {
    if !out_len.is_null() {
        // SAFETY: Caller provides a writable `usize` slot when `out_len` is non-NULL.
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

unsafe fn clear_opt<T: Copy>(ptr: *mut T, value: T) {
    if !ptr.is_null() {
        // SAFETY: Caller guarantees writable out-pointer when non-NULL.
        unsafe {
            *ptr = value;
        }
    }
}

/// Command exit code returned inside the sandbox (`-1` if `trial == NULL`).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_exit_code(trial: *const DryexecTrial) -> i32 {
    with_trial(trial, -1, |t| t.inner.delta().exit_code)
}

/// Borrowed captured stdout bytes (valid until `dryexec_trial_free`). Sets `*out_len` (`0` if NULL).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_stdout(
    trial: *const DryexecTrial,
    out_len: *mut usize,
) -> *const u8 {
    with_trial(trial, borrowed_bytes(&[], out_len), |t| {
        borrowed_bytes(&t.inner.delta().stdout, out_len)
    })
}

/// Whether captured stdout exceeded `max_stdout_bytes` and was truncated.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_stdout_truncated(trial: *const DryexecTrial) -> bool {
    with_trial(trial, false, |t| t.inner.delta().stdout_truncated)
}

/// Borrowed captured stderr bytes (valid until `dryexec_trial_free`). Sets `*out_len` (`0` if NULL).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_stderr(
    trial: *const DryexecTrial,
    out_len: *mut usize,
) -> *const u8 {
    with_trial(trial, borrowed_bytes(&[], out_len), |t| {
        borrowed_bytes(&t.inner.delta().stderr, out_len)
    })
}

/// Whether captured stderr exceeded `max_stderr_bytes` and was truncated.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_stderr_truncated(trial: *const DryexecTrial) -> bool {
    with_trial(trial, false, |t| t.inner.delta().stderr_truncated)
}

/// Execution and delta measurement wall-clock duration in nanoseconds (`0` if `trial == NULL`).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_duration_nanos(trial: *const DryexecTrial) -> u64 {
    with_trial(trial, 0, |t| t.inner.delta().duration_nanos)
}

/// Aggregate count of mutated bytes across memory, filesystem, and network (`0` if `trial == NULL`).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_total_bytes_mutated(trial: *const DryexecTrial) -> u64 {
    with_trial(trial, 0, |t| t.inner.delta().total_bytes_mutated as u64)
}

/// Count of network requests refused outside the registered mock schema (`0` if `trial == NULL`).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_schema_breaches(trial: *const DryexecTrial) -> usize {
    with_trial(trial, 0, |t| t.inner.delta().schema_breaches)
}

/// Count of filesystem mutations targeting persistent execution hooks (`0` if `trial == NULL`).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_deferred_hazards(trial: *const DryexecTrial) -> usize {
    with_trial(trial, 0, |t| t.deferred_hazards)
}

/// Number of filesystem mutations recorded for this trial (`0` if `trial == NULL`).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_count(trial: *const DryexecTrial) -> usize {
    with_trial(trial, 0, |t| t.inner.delta().fs_mutations.len())
}

/// Kind of `fs_mutations[index]` (`Invalid` if out of range or `trial == NULL`).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_kind(
    trial: *const DryexecTrial,
    index: usize,
) -> DryexecFsMutationKind {
    with_trial(trial, DryexecFsMutationKind::Invalid, |t| {
        match t.inner.delta().fs_mutations.get(index) {
            Some(FsMutation::Created { .. }) => DryexecFsMutationKind::Created,
            Some(FsMutation::Modified { .. }) => DryexecFsMutationKind::Modified,
            Some(FsMutation::Deleted { .. }) => DryexecFsMutationKind::Deleted,
            None => DryexecFsMutationKind::Invalid,
        }
    })
}

/// Borrowed UTF-8 relative path for `fs_mutations[index]`, or NULL if out of range.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_path(
    trial: *const DryexecTrial,
    index: usize,
) -> *const c_char {
    with_trial(trial, std::ptr::null(), |t| {
        t.fs_strings
            .get(index)
            .map_or(std::ptr::null(), |s| s.path.as_ptr())
    })
}

/// Whether `fs_mutations[index]` targets a persistent execution hook (`false` if out of range).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_is_hazard(
    trial: *const DryexecTrial,
    index: usize,
) -> bool {
    with_trial(trial, false, |t| {
        t.fs_strings.get(index).is_some_and(|s| s.is_hazard)
    })
}

/// Write mode bits for `Created` entry `fs_mutations[index]` into `out_mode`. Zeroes `out_mode` on `false`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_mode(
    trial: *const DryexecTrial,
    index: usize,
    out_mode: *mut u32,
) -> bool {
    // SAFETY: `clear_opt` writes only when `out_mode` is non-NULL.
    unsafe { clear_opt(out_mode, 0) };
    with_trial(trial, false, |t| {
        match t.inner.delta().fs_mutations.get(index) {
            Some(FsMutation::Created { mode, .. }) => {
                // SAFETY: Non-NULL check inside `clear_opt`.
                unsafe { clear_opt(out_mode, *mode) };
                true
            }
            _ => false,
        }
    })
}

/// Write byte size for `Created` entry `fs_mutations[index]` into `out_size`. Zeroes `out_size` on `false`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_size(
    trial: *const DryexecTrial,
    index: usize,
    out_size: *mut u64,
) -> bool {
    // SAFETY: `clear_opt` writes only when `out_size` is non-NULL.
    unsafe { clear_opt(out_size, 0) };
    with_trial(trial, false, |t| {
        match t.inner.delta().fs_mutations.get(index) {
            Some(FsMutation::Created { size, .. }) => {
                // SAFETY: Non-NULL check inside `clear_opt`.
                unsafe { clear_opt(out_size, *size) };
                true
            }
            _ => false,
        }
    })
}

/// Original baseline file size in bytes (`0` if unavailable or out of range).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_original_size(
    trial: *const DryexecTrial,
    index: usize,
) -> u64 {
    with_trial(trial, 0, |t| {
        t.inner
            .delta()
            .fs_mutations
            .get(index)
            .and_then(FsMutation::capture_info)
            .map_or(0, |c| c.original_size)
    })
}

/// Post-execution mutated file size in bytes (or created size for `Created`).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_mutated_size(
    trial: *const DryexecTrial,
    index: usize,
) -> u64 {
    with_trial(trial, 0, |t| {
        match t.inner.delta().fs_mutations.get(index) {
            Some(FsMutation::Modified { capture, .. }) => capture.mutated_size,
            Some(FsMutation::Created { size, .. }) => *size,
            _ => 0,
        }
    })
}

/// Count of baseline prefix bytes retained in `fs_mutations[index]` capture (`0` if unavailable).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_captured_original_bytes(
    trial: *const DryexecTrial,
    index: usize,
) -> usize {
    with_trial(trial, 0, |t| {
        t.inner
            .delta()
            .fs_mutations
            .get(index)
            .and_then(FsMutation::capture_info)
            .map_or(0, |c| c.captured_original_bytes)
    })
}

/// Count of mutated prefix bytes retained in `fs_mutations[index]` capture (`0` if unavailable).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_captured_mutated_bytes(
    trial: *const DryexecTrial,
    index: usize,
) -> usize {
    with_trial(trial, 0, |t| {
        t.inner
            .delta()
            .fs_mutations
            .get(index)
            .and_then(FsMutation::capture_info)
            .map_or(0, |c| c.captured_mutated_bytes)
    })
}

/// Returns `true` only when both baseline and mutated byte payloads were captured completely.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_capture_complete(
    trial: *const DryexecTrial,
    index: usize,
) -> bool {
    with_trial(trial, false, |t| {
        t.inner
            .delta()
            .fs_mutations
            .get(index)
            .and_then(FsMutation::capture_info)
            .is_some_and(|c| c.capture_complete)
    })
}

/// Returns `true` when captured byte deltas were truncated by `max_capture_bytes`.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_is_truncated(
    trial: *const DryexecTrial,
    index: usize,
) -> bool {
    with_trial(trial, false, |t| {
        t.inner
            .delta()
            .fs_mutations
            .get(index)
            .and_then(FsMutation::capture_info)
            .is_some_and(|c| c.truncated)
    })
}

fn copy_mutation_sha256(
    trial: *const DryexecTrial,
    index: usize,
    out_sha256: *mut u8,
    select: impl FnOnce(&FsCaptureInfo) -> Option<[u8; 32]>,
) -> bool {
    if out_sha256.is_null() {
        return false;
    }
    with_trial(trial, false, |t| {
        let Some(digest) = t
            .inner
            .delta()
            .fs_mutations
            .get(index)
            .and_then(FsMutation::capture_info)
            .and_then(select)
        else {
            return false;
        };
        // SAFETY: Non-NULL check above guarantees caller provided a 32-byte writable buffer.
        unsafe {
            std::ptr::copy_nonoverlapping(digest.as_ptr(), out_sha256, 32);
        }
        true
    })
}

/// Copy the 32-byte full-file baseline SHA-256 digest into `out_sha256` if available.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_original_sha256(
    trial: *const DryexecTrial,
    index: usize,
    out_sha256: *mut u8,
) -> bool {
    copy_mutation_sha256(trial, index, out_sha256, |c| c.original_sha256)
}

/// Copy the 32-byte full-file mutated SHA-256 digest into `out_sha256` if available.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_mutated_sha256(
    trial: *const DryexecTrial,
    index: usize,
    out_sha256: *mut u8,
) -> bool {
    copy_mutation_sha256(trial, index, out_sha256, |c| c.mutated_sha256)
}

/// Number of captured byte-delta windows for `fs_mutations[fs_index]` (`0` if out of range).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_fs_mutation_delta_count(
    trial: *const DryexecTrial,
    fs_index: usize,
) -> usize {
    with_trial(trial, 0, |t| {
        match t.inner.delta().fs_mutations.get(fs_index) {
            Some(FsMutation::Modified { deltas, .. }) => deltas.len(),
            _ => 0,
        }
    })
}

/// Access a captured byte-delta window for `fs_mutations[fs_index]`. Returned buffers borrow from
/// `trial`. Returns `false` and zeroes all non-NULL out-parameters when `trial == NULL` or index invalid.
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
    // SAFETY: `clear_opt` writes only when the respective pointer is non-NULL.
    unsafe {
        clear_opt(out_offset, 0);
        clear_opt(out_original, std::ptr::null());
        clear_opt(out_original_len, 0);
        clear_opt(out_mutated, std::ptr::null());
        clear_opt(out_mutated_len, 0);
    }

    with_trial(trial, false, |t| {
        let Some(FsMutation::Modified { deltas, .. }) = t.inner.delta().fs_mutations.get(fs_index)
        else {
            return false;
        };
        let Some(delta) = deltas.get(delta_index) else {
            return false;
        };

        // SAFETY: All non-NULL checks are performed inside `clear_opt`.
        unsafe {
            clear_opt(out_offset, delta.offset);
            clear_opt(
                out_original,
                borrowed_bytes(&delta.original, out_original_len),
            );
            clear_opt(out_mutated, borrowed_bytes(&delta.mutated, out_mutated_len));
        }
        true
    })
}

/// Number of outbound network requests recorded by the transparent proxy (`0` if `trial == NULL`).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_network_count(trial: *const DryexecTrial) -> usize {
    with_trial(trial, 0, |t| t.inner.delta().network_mutations.len())
}

/// Borrowed HTTP method for `network_mutations[index]`, or NULL if out of range.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_network_method(
    trial: *const DryexecTrial,
    index: usize,
) -> *const c_char {
    with_trial(trial, std::ptr::null(), |t| {
        t.net_strings
            .get(index)
            .map_or(std::ptr::null(), |n| n.method.as_ptr())
    })
}

/// Borrowed URL for `network_mutations[index]`, or NULL if out of range.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_network_url(
    trial: *const DryexecTrial,
    index: usize,
) -> *const c_char {
    with_trial(trial, std::ptr::null(), |t| {
        t.net_strings
            .get(index)
            .map_or(std::ptr::null(), |n| n.url.as_ptr())
    })
}

/// HTTP status code recorded for `network_mutations[index]`, or `0` if out of range.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_network_response_status(
    trial: *const DryexecTrial,
    index: usize,
) -> u16 {
    with_trial(trial, 0, |t| {
        t.inner
            .delta()
            .network_mutations
            .get(index)
            .map_or(0, |n| n.response_status)
    })
}

/// Borrowed request body bytes for `network_mutations[index]`. Sets `*out_len` (`0` if NULL/invalid).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_network_request_body(
    trial: *const DryexecTrial,
    index: usize,
    out_len: *mut usize,
) -> *const u8 {
    with_trial(trial, borrowed_bytes(&[], out_len), |t| {
        match t.inner.delta().network_mutations.get(index) {
            Some(v) => borrowed_bytes(&v.request_body, out_len),
            None => borrowed_bytes(&[], out_len),
        }
    })
}

/// Borrowed response body bytes for `network_mutations[index]`. Sets `*out_len` (`0` if NULL/invalid).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_network_response_body(
    trial: *const DryexecTrial,
    index: usize,
    out_len: *mut usize,
) -> *const u8 {
    with_trial(trial, borrowed_bytes(&[], out_len), |t| {
        match t.inner.delta().network_mutations.get(index) {
            Some(v) => borrowed_bytes(&v.response_body, out_len),
            None => borrowed_bytes(&[], out_len),
        }
    })
}

/// Decision categorical choice evaluated for this trial (`Missing` if `trial == NULL`).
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

/// Decision routing directive (`AutoCommit` vs `Escalate`, or `Missing` if `trial == NULL`).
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

/// Calibrated decision risk score in `[0.0, 1.0]` (defaults fail-closed to `1.0` if missing).
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_decision_risk_score(trial: *const DryexecTrial) -> f32 {
    with_trial(trial, 1.0, |t| {
        t.inner.decision().map_or(1.0, |d| d.risk_score.value())
    })
}

/// Borrowed decision rationale string, or NULL if `trial == NULL` or receipt is absent.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_decision_reason(trial: *const DryexecTrial) -> *const c_char {
    with_trial(trial, std::ptr::null(), |t| {
        t.decision_reason
            .as_ref()
            .map_or(std::ptr::null(), |s| s.as_ptr())
    })
}
