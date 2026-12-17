#ifndef DRYEXEC_H
#define DRYEXEC_H

/* Generated automatically by cbindgen from crates/dry-exec-c. Do not edit manually. */

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <stddef.h>

/*
 Current C ABI major version. Experimental until 1.0 release.
 */
#define DRYEXEC_ABI_VERSION 1

/*
 Non-zero flag documenting that the C ABI is experimental prior to v1.0.
 */
#define DRYEXEC_EXPERIMENTAL_ABI 1

/*
 C ABI result codes returned by all `dryexec_*` status functions.
 */
typedef enum DryexecStatus {
  DRYEXEC_STATUS_OK = 0,
  DRYEXEC_STATUS_INVALID_ARGUMENT = 1,
  DRYEXEC_STATUS_ABI_MISMATCH = 2,
  DRYEXEC_STATUS_ISOLATION_SETUP = 3,
  DRYEXEC_STATUS_SYSCALL_VIOLATION = 4,
  DRYEXEC_STATUS_TIMEOUT = 5,
  DRYEXEC_STATUS_DELTA_COMPUTATION = 6,
  DRYEXEC_STATUS_ESCALATION_REQUIRED = 7,
  DRYEXEC_STATUS_WORKSPACE_CONFLICT = 8,
  DRYEXEC_STATUS_INVALID_STATE = 9,
  DRYEXEC_STATUS_COMMIT_FAILED = 10,
  DRYEXEC_STATUS_RECOVERY_NEEDED = 11,
  DRYEXEC_STATUS_INTERNAL_ERROR = 255,
} DryexecStatus;

/*
 Isolation strength requested for an isolated workspace trial.
 */
typedef enum DryexecSecurityLevel {
  DRYEXEC_SECURITY_LEVEL_NONE = 0,
  DRYEXEC_SECURITY_LEVEL_PROCESS = 1,
  DRYEXEC_SECURITY_LEVEL_USERNS_LANDLOCK = 2,
  DRYEXEC_SECURITY_LEVEL_GVISOR = 3,
  DRYEXEC_SECURITY_LEVEL_MICROVM = 4,
} DryexecSecurityLevel;

/*
 Lifecycle states exposed over the C ABI.
 */
typedef enum DryexecTrialState {
  DRYEXEC_TRIAL_STATE_RUNNING = 0,
  DRYEXEC_TRIAL_STATE_PENDING_REVIEW = 1,
  DRYEXEC_TRIAL_STATE_COMMITTING = 2,
  DRYEXEC_TRIAL_STATE_COMMITTED = 3,
  DRYEXEC_TRIAL_STATE_ROLLED_BACK = 4,
  DRYEXEC_TRIAL_STATE_FAILED = 5,
  DRYEXEC_TRIAL_STATE_RECOVERY_NEEDED = 6,
} DryexecTrialState;

/*
 Filesystem mutation kind exposed on inspected deltas.
 */
typedef enum DryexecFsMutationKind {
  DRYEXEC_FS_MUTATION_KIND_INVALID = 0,
  DRYEXEC_FS_MUTATION_KIND_CREATED = 1,
  DRYEXEC_FS_MUTATION_KIND_MODIFIED = 2,
  DRYEXEC_FS_MUTATION_KIND_DELETED = 3,
} DryexecFsMutationKind;

/*
 System-One decision choice category.
 */
typedef enum DryexecChoice {
  DRYEXEC_CHOICE_MISSING = 0,
  DRYEXEC_CHOICE_ALLOWED = 1,
  DRYEXEC_CHOICE_BLOCKED = 2,
  DRYEXEC_CHOICE_VIOLATED = 3,
} DryexecChoice;

/*
 System-One escalation routing result.
 */
typedef enum DryexecNoul {
  DRYEXEC_NOUL_MISSING = 0,
  DRYEXEC_NOUL_AUTO_COMMIT = 1,
  DRYEXEC_NOUL_ESCALATE = 2,
} DryexecNoul;

/*
 Explicit commit authorization mode for `dryexec_trial_commit`.

 `ApproveEscalated` authorizes high-risk `Allowed + Escalate` receipts only; `Blocked`,
 `Violated`, and missing decision receipts are never committable through the C API.
 */
typedef enum DryexecCommitAuthorization {
  DRYEXEC_COMMIT_AUTHORIZATION_NORMAL = 0,
  DRYEXEC_COMMIT_AUTHORIZATION_APPROVE_ESCALATED = 1,
} DryexecCommitAuthorization;

/*
 Opaque error object populated on failed `dryexec_*` calls.

 Ownership: allocated by the library and owned by the caller. Release with `dryexec_error_free`.
 Returned strings remain valid until `dryexec_error_free` is called.
 */
typedef struct DryexecError DryexecError;

/*
 Opaque handle to a completed workspace trial awaiting caller inspection and commit/rollback.

 Ownership: allocated by `dryexec_trial_run`; release via `dryexec_trial_free`.
 Calling `dryexec_trial_free` on a `PendingReview` handle automatically rolls back scratch state.
 Thread safety: read inspection getters require synchronization against `dryexec_trial_free`;
 concurrent mutating transitions (`commit`/`rollback`) detect in-progress commits and reject
 invalid state transitions with `DryexecStatus::InvalidState`.
 */
typedef struct DryexecTrial DryexecTrial;

/*
 Deterministic mock HTTP route descriptor registered for the isolated network proxy.
 */
typedef struct DryexecMockEndpoint {
  uint32_t struct_size;
  const char *method;
  const char *path;
  uint16_t status_code;
  const uint8_t *body;
  uintptr_t body_len;
  const char *content_type;
  uint64_t latency_ms;
  uint64_t jitter_ms;
} DryexecMockEndpoint;

/*
 Versioned, size-checked configuration passed to `dryexec_trial_run`.

 Always initialize via `dryexec_trial_options_init(&opts, sizeof(opts))` before setting fields.
 Note: A `0` value in `timeout_ms`, `max_stdout_bytes`, `max_stderr_bytes`,
 `max_workspace_bytes`, `max_processes`, or `enforced_memory_limit_bytes` disables that limit;
 `max_capture_bytes == 0` falls back to the 8 MiB default prefix cap.
 */
typedef struct DryexecTrialOptions {
  uint32_t abi_version;
  uint32_t struct_size;
  const char *workspace_dir;
  const char *const *argv;
  uintptr_t argc;
  uint64_t max_mutated_bytes;
  uint64_t max_network_calls;
  float auto_commit_threshold;
  enum DryexecSecurityLevel minimum_security_level;
  bool rootless;
  uint64_t timeout_ms;
  uint64_t max_stdout_bytes;
  uint64_t max_stderr_bytes;
  uint64_t max_workspace_bytes;
  uint64_t max_capture_bytes;
  uint64_t max_processes;
  uint64_t tracked_memory_bytes;
  uint64_t enforced_memory_limit_bytes;
  const struct DryexecMockEndpoint *mock_endpoints;
  uintptr_t mock_endpoint_count;
  uint64_t reserved[8];
} DryexecTrialOptions;

/*
 Host kernel isolation capabilities reported by `dryexec_capabilities`.
 */
typedef struct DryexecCapabilities {
  uint32_t abi_version;
  uint32_t struct_size;
  bool has_landlock;
  bool has_userns;
  bool has_seatbelt;
  enum DryexecSecurityLevel max_security_level;
  uint64_t reserved[4];
} DryexecCapabilities;

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/*
 Static NUL-terminated crate version string.
 */
const char *dryexec_version(void);

/*
 Return the compiled `DRYEXEC_ABI_VERSION`.
 */
uint32_t dryexec_abi_version(void);

/*
 Return the status code carried by `err`, or `DryexecStatus::InvalidArgument` if `err == NULL`.
 */
enum DryexecStatus dryexec_error_code(const struct DryexecError *err);

/*
 Return a borrowed UTF-8 NUL-terminated error message, or NULL if `err == NULL`.
 Valid until `dryexec_error_free(err)`.
 */
const char *dryexec_error_message(const struct DryexecError *err);

/*
 Return the intercepted syscall number when `code == SyscallViolation`, or 0 otherwise.
 */
uint32_t dryexec_error_syscall_nr(const struct DryexecError *err);

/*
 Return the instruction pointer when `code == SyscallViolation`, or 0 otherwise.
 */
uint64_t dryexec_error_instruction_pointer(const struct DryexecError *err);

/*
 Return the preserved journal path if commit entered `RecoveryNeeded`, or NULL otherwise.
 */
const char *dryexec_error_recovery_journal_path(const struct DryexecError *err);

/*
 Free a `DryexecError` allocated by the library. Passing NULL is a safe no-op.
 */
void dryexec_error_free(struct DryexecError *err);

/*
 Run an isolated command in a temporary clone of `workspace_dir` (or empty scratch root).

 On `DryexecStatus::Ok`, writes a heap-allocated handle to `*out_trial`; release it with
 `dryexec_trial_free`. Original `workspace_dir` remains untouched until `dryexec_trial_commit`.
 */
enum DryexecStatus dryexec_trial_run(const struct DryexecTrialOptions *opts,
                                     struct DryexecTrial **out_trial,
                                     struct DryexecError **out_err);

/*
 Commit staged workspace changes using journaled recovery semantics and authorization checks.

 `authorization` must be `DRYEXEC_COMMIT_AUTHORIZATION_NORMAL` (`0`) or
 `DRYEXEC_COMMIT_AUTHORIZATION_APPROVE_ESCALATED` (`1`).
 */
enum DryexecStatus dryexec_trial_commit(struct DryexecTrial *trial,
                                        uint32_t authorization,
                                        struct DryexecError **out_err);

/*
 Discard trial scratch changes without mutating `workspace_dir`.
 */
enum DryexecStatus dryexec_trial_rollback(struct DryexecTrial *trial,
                                          struct DryexecError **out_err);

/*
 Return current trial lifecycle state, or `DryexecTrialState::Failed` if `trial == NULL`.
 */
enum DryexecTrialState dryexec_trial_state(const struct DryexecTrial *trial);

/*
 Return a newly allocated recovery journal path string if `state == RecoveryNeeded`, else NULL.
 Free non-NULL returns with `dryexec_string_free`.
 */
char *dryexec_trial_recovery_journal_path(const struct DryexecTrial *trial);

/*
 Free a string returned by `dryexec_*` string-allocating helpers. NULL is a no-op.
 */
void dryexec_string_free(char *s);

/*
 Recover any interrupted commit journals left inside `workspace_dir`.

 Sets `*out_recovered_count` (when non-NULL) to the number of recovered journals.
 */
enum DryexecStatus dryexec_recover_workspace_journals(const char *workspace_dir,
                                                      uintptr_t *out_recovered_count,
                                                      struct DryexecError **out_err);

/*
 Release a `DryexecTrial` handle. Passing NULL is a safe no-op.

 Any `PendingReview` scratch directory is discarded automatically. Preserved journals for
 `RecoveryNeeded` trials remain on disk.
 */
void dryexec_trial_free(struct DryexecTrial *trial);

/*
 Command exit code returned inside the sandbox (`-1` if `trial == NULL`).
 */
int32_t dryexec_trial_exit_code(const struct DryexecTrial *trial);

/*
 Borrowed captured stdout bytes (valid until `dryexec_trial_free`). Sets `*out_len` (`0` if NULL).
 */
const uint8_t *dryexec_trial_stdout(const struct DryexecTrial *trial, uintptr_t *out_len);

/*
 Whether captured stdout exceeded `max_stdout_bytes` and was truncated.
 */
bool dryexec_trial_stdout_truncated(const struct DryexecTrial *trial);

/*
 Borrowed captured stderr bytes (valid until `dryexec_trial_free`). Sets `*out_len` (`0` if NULL).
 */
const uint8_t *dryexec_trial_stderr(const struct DryexecTrial *trial, uintptr_t *out_len);

/*
 Whether captured stderr exceeded `max_stderr_bytes` and was truncated.
 */
bool dryexec_trial_stderr_truncated(const struct DryexecTrial *trial);

/*
 Execution and delta measurement wall-clock duration in nanoseconds (`0` if `trial == NULL`).
 */
uint64_t dryexec_trial_duration_nanos(const struct DryexecTrial *trial);

/*
 Aggregate count of mutated bytes across memory, filesystem, and network (`0` if `trial == NULL`).
 */
uint64_t dryexec_trial_total_bytes_mutated(const struct DryexecTrial *trial);

/*
 Count of network requests refused outside the registered mock schema (`0` if `trial == NULL`).
 */
uintptr_t dryexec_trial_schema_breaches(const struct DryexecTrial *trial);

/*
 Count of filesystem mutations targeting persistent execution hooks (`0` if `trial == NULL`).
 */
uintptr_t dryexec_trial_deferred_hazards(const struct DryexecTrial *trial);

/*
 Number of filesystem mutations recorded for this trial (`0` if `trial == NULL`).
 */
uintptr_t dryexec_trial_fs_mutation_count(const struct DryexecTrial *trial);

/*
 Kind of `fs_mutations[index]` (`Invalid` if out of range or `trial == NULL`).
 */
enum DryexecFsMutationKind dryexec_trial_fs_mutation_kind(const struct DryexecTrial *trial,
                                                          uintptr_t index);

/*
 Borrowed UTF-8 relative path for `fs_mutations[index]`, or NULL if out of range.
 */
const char *dryexec_trial_fs_mutation_path(const struct DryexecTrial *trial, uintptr_t index);

/*
 Whether `fs_mutations[index]` targets a persistent execution hook (`false` if out of range).
 */
bool dryexec_trial_fs_mutation_is_hazard(const struct DryexecTrial *trial, uintptr_t index);

/*
 Write mode bits for `Created` entry `fs_mutations[index]` into `out_mode`. Zeroes `out_mode` on `false`.
 */
bool dryexec_trial_fs_mutation_mode(const struct DryexecTrial *trial,
                                    uintptr_t index,
                                    uint32_t *out_mode);

/*
 Write byte size for `Created` entry `fs_mutations[index]` into `out_size`. Zeroes `out_size` on `false`.
 */
bool dryexec_trial_fs_mutation_size(const struct DryexecTrial *trial,
                                    uintptr_t index,
                                    uint64_t *out_size);

/*
 Original baseline file size in bytes (`0` if unavailable or out of range).
 */
uint64_t dryexec_trial_fs_mutation_original_size(const struct DryexecTrial *trial, uintptr_t index);

/*
 Post-execution mutated file size in bytes (or created size for `Created`).
 */
uint64_t dryexec_trial_fs_mutation_mutated_size(const struct DryexecTrial *trial, uintptr_t index);

/*
 Count of baseline prefix bytes retained in `fs_mutations[index]` capture (`0` if unavailable).
 */
uintptr_t dryexec_trial_fs_mutation_captured_original_bytes(const struct DryexecTrial *trial,
                                                            uintptr_t index);

/*
 Count of mutated prefix bytes retained in `fs_mutations[index]` capture (`0` if unavailable).
 */
uintptr_t dryexec_trial_fs_mutation_captured_mutated_bytes(const struct DryexecTrial *trial,
                                                           uintptr_t index);

/*
 Returns `true` only when both baseline and mutated byte payloads were captured completely.
 */
bool dryexec_trial_fs_mutation_capture_complete(const struct DryexecTrial *trial, uintptr_t index);

/*
 Returns `true` when captured byte deltas were truncated by `max_capture_bytes`.
 */
bool dryexec_trial_fs_mutation_is_truncated(const struct DryexecTrial *trial, uintptr_t index);

/*
 Copy the 32-byte full-file baseline SHA-256 digest into `out_sha256` if available.
 */
bool dryexec_trial_fs_mutation_original_sha256(const struct DryexecTrial *trial,
                                               uintptr_t index,
                                               uint8_t *out_sha256);

/*
 Copy the 32-byte full-file mutated SHA-256 digest into `out_sha256` if available.
 */
bool dryexec_trial_fs_mutation_mutated_sha256(const struct DryexecTrial *trial,
                                              uintptr_t index,
                                              uint8_t *out_sha256);

/*
 Number of captured byte-delta windows for `fs_mutations[fs_index]` (`0` if out of range).
 */
uintptr_t dryexec_trial_fs_mutation_delta_count(const struct DryexecTrial *trial,
                                                uintptr_t fs_index);

/*
 Access a captured byte-delta window for `fs_mutations[fs_index]`. Returned buffers borrow from
 `trial`. Returns `false` and zeroes all non-NULL out-parameters when `trial == NULL` or index invalid.
 */
bool dryexec_trial_fs_mutation_delta(const struct DryexecTrial *trial,
                                     uintptr_t fs_index,
                                     uintptr_t delta_index,
                                     uintptr_t *out_offset,
                                     const uint8_t **out_original,
                                     uintptr_t *out_original_len,
                                     const uint8_t **out_mutated,
                                     uintptr_t *out_mutated_len);

/*
 Number of outbound network requests recorded by the transparent proxy (`0` if `trial == NULL`).
 */
uintptr_t dryexec_trial_network_count(const struct DryexecTrial *trial);

/*
 Borrowed HTTP method for `network_mutations[index]`, or NULL if out of range.
 */
const char *dryexec_trial_network_method(const struct DryexecTrial *trial, uintptr_t index);

/*
 Borrowed URL for `network_mutations[index]`, or NULL if out of range.
 */
const char *dryexec_trial_network_url(const struct DryexecTrial *trial, uintptr_t index);

/*
 HTTP status code recorded for `network_mutations[index]`, or `0` if out of range.
 */
uint16_t dryexec_trial_network_response_status(const struct DryexecTrial *trial, uintptr_t index);

/*
 Borrowed request body bytes for `network_mutations[index]`. Sets `*out_len` (`0` if NULL/invalid).
 */
const uint8_t *dryexec_trial_network_request_body(const struct DryexecTrial *trial,
                                                  uintptr_t index,
                                                  uintptr_t *out_len);

/*
 Borrowed response body bytes for `network_mutations[index]`. Sets `*out_len` (`0` if NULL/invalid).
 */
const uint8_t *dryexec_trial_network_response_body(const struct DryexecTrial *trial,
                                                   uintptr_t index,
                                                   uintptr_t *out_len);

/*
 Decision categorical choice evaluated for this trial (`Missing` if `trial == NULL`).
 */
enum DryexecChoice dryexec_trial_decision_choice(const struct DryexecTrial *trial);

/*
 Decision routing directive (`AutoCommit` vs `Escalate`, or `Missing` if `trial == NULL`).
 */
enum DryexecNoul dryexec_trial_decision_noul(const struct DryexecTrial *trial);

/*
 Calibrated decision risk score in `[0.0, 1.0]` (defaults fail-closed to `1.0` if missing).
 */
float dryexec_trial_decision_risk_score(const struct DryexecTrial *trial);

/*
 Borrowed decision rationale string, or NULL if `trial == NULL` or receipt is absent.
 */
const char *dryexec_trial_decision_reason(const struct DryexecTrial *trial);

/*
 Initialize a `DryexecTrialOptions` buffer (or legacy v1 prefix) with calibrated defaults.

 Preserves the `0.5` risk threshold, `30_000ms` timeout, and bounded `1 MiB` stdio limits.
 */
enum DryexecStatus dryexec_trial_options_init(struct DryexecTrialOptions *opts,
                                              uintptr_t struct_size);

/*
 Probe native host isolation capabilities.
 */
struct DryexecCapabilities dryexec_capabilities(void);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* DRYEXEC_H */
