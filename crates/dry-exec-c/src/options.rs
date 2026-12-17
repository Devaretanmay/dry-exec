//! Size-aware, ABI-versioned C configuration structs and host capability probing.

use crate::error::{DryexecError, DryexecStatus, write_error_out};
use dry_exec_core::MAX_DIFF_CAPTURE_BYTES;
use dry_exec_core::delta::{MockResponse, NetworkMockSchema};
use dry_exec_core::trial::{
    DEFAULT_AUTO_COMMIT_THRESHOLD, DEFAULT_MAX_MUTATED_BYTES, DEFAULT_MAX_NETWORK_CALLS,
    DEFAULT_STDIO_CAPTURE_BYTES, DEFAULT_TIMEOUT_MS, ResourceLimits, SecurityLevel, TrialConfig,
    probe_capabilities,
};
use std::collections::HashMap;
use std::ffi::CStr;
use std::os::raw::c_char;
use std::path::PathBuf;

/// Current C ABI major version. Experimental until 1.0 release.
pub const DRYEXEC_ABI_VERSION: u32 = 1;

/// Non-zero flag documenting that the C ABI is experimental prior to v1.0.
pub const DRYEXEC_EXPERIMENTAL_ABI: u32 = 1;

/// Isolation strength requested for an isolated workspace trial.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryexecSecurityLevel {
    None = 0,
    Process = 1,
    UsernsLandlock = 2,
    Gvisor = 3,
    Microvm = 4,
}

impl From<DryexecSecurityLevel> for SecurityLevel {
    fn from(level: DryexecSecurityLevel) -> Self {
        match level {
            DryexecSecurityLevel::None => SecurityLevel::None,
            DryexecSecurityLevel::Process => SecurityLevel::Process,
            DryexecSecurityLevel::UsernsLandlock => SecurityLevel::UsernsLandlock,
            DryexecSecurityLevel::Gvisor => SecurityLevel::Gvisor,
            DryexecSecurityLevel::Microvm => SecurityLevel::Microvm,
        }
    }
}

impl From<SecurityLevel> for DryexecSecurityLevel {
    fn from(level: SecurityLevel) -> Self {
        match level {
            SecurityLevel::None => DryexecSecurityLevel::None,
            SecurityLevel::Process => DryexecSecurityLevel::Process,
            SecurityLevel::UsernsLandlock => DryexecSecurityLevel::UsernsLandlock,
            SecurityLevel::Gvisor => DryexecSecurityLevel::Gvisor,
            SecurityLevel::Microvm => DryexecSecurityLevel::Microvm,
        }
    }
}

/// Host kernel isolation capabilities reported by `dryexec_capabilities`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DryexecCapabilities {
    pub abi_version: u32,
    pub struct_size: u32,
    pub has_landlock: bool,
    pub has_userns: bool,
    pub has_seatbelt: bool,
    pub max_security_level: DryexecSecurityLevel,
}

/// Deterministic mock HTTP route descriptor registered for the isolated network proxy.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DryexecMockEndpoint {
    pub struct_size: u32,
    pub method: *const c_char,
    pub path: *const c_char,
    pub status_code: u16,
    pub body: *const u8,
    pub body_len: usize,
    pub content_type: *const c_char,
    pub latency_ms: u64,
    pub jitter_ms: u64,
}

/// Versioned, size-checked configuration passed to `dryexec_trial_run`.
///
/// Always initialize via `dryexec_trial_options_init(&opts, sizeof(opts))` before setting fields.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DryexecTrialOptions {
    pub abi_version: u32,
    pub struct_size: u32,
    pub workspace_dir: *const c_char,
    pub argv: *const *const c_char,
    pub argc: usize,
    pub max_mutated_bytes: u64,
    pub max_network_calls: u64,
    pub auto_commit_threshold: f32,
    pub minimum_security_level: DryexecSecurityLevel,
    pub rootless: bool,
    pub timeout_ms: u64,
    pub max_stdout_bytes: u64,
    pub max_stderr_bytes: u64,
    pub max_workspace_bytes: u64,
    pub max_capture_bytes: u64,
    pub max_processes: u64,
    pub tracked_memory_bytes: u64,
    pub enforced_memory_limit_bytes: u64,
    pub mock_endpoints: *const DryexecMockEndpoint,
    pub mock_endpoint_count: usize,
    pub reserved: [u64; 8],
}

/// Mirror of `DryexecTrialOptions` using plain integer primitives so reading arbitrary C caller
/// bytes cannot materialize an invalid `enum` discriminant or `bool` bit-pattern before validation.
#[repr(C)]
#[derive(Clone, Copy)]
struct RawTrialOptions {
    abi_version: u32,
    struct_size: u32,
    workspace_dir: *const c_char,
    argv: *const *const c_char,
    argc: usize,
    max_mutated_bytes: u64,
    max_network_calls: u64,
    auto_commit_threshold: f32,
    minimum_security_level: u32,
    rootless: u8,
    timeout_ms: u64,
    max_stdout_bytes: u64,
    max_stderr_bytes: u64,
    max_workspace_bytes: u64,
    max_capture_bytes: u64,
    max_processes: u64,
    tracked_memory_bytes: u64,
    enforced_memory_limit_bytes: u64,
    mock_endpoints: *const DryexecMockEndpoint,
    mock_endpoint_count: usize,
    reserved: [u64; 8],
}

const _: () = {
    assert!(std::mem::size_of::<RawTrialOptions>() == std::mem::size_of::<DryexecTrialOptions>());
    assert!(std::mem::align_of::<RawTrialOptions>() == std::mem::align_of::<DryexecTrialOptions>());
    assert!(
        std::mem::offset_of!(RawTrialOptions, minimum_security_level)
            == std::mem::offset_of!(DryexecTrialOptions, minimum_security_level)
    );
    assert!(
        std::mem::offset_of!(RawTrialOptions, rootless)
            == std::mem::offset_of!(DryexecTrialOptions, rootless)
    );
};

impl TryFrom<u32> for DryexecSecurityLevel {
    type Error = ();

    fn try_from(raw: u32) -> Result<Self, ()> {
        match raw {
            0 => Ok(Self::None),
            1 => Ok(Self::Process),
            2 => Ok(Self::UsernsLandlock),
            3 => Ok(Self::Gvisor),
            4 => Ok(Self::Microvm),
            _ => Err(()),
        }
    }
}

/// Minimum options prefix size required for backwards-compatible v1 callers.
const MIN_V1_OPTIONS_SIZE: usize =
    std::mem::offset_of!(DryexecTrialOptions, max_network_calls) + std::mem::size_of::<u64>();

fn default_raw_options() -> RawTrialOptions {
    RawTrialOptions {
        abi_version: DRYEXEC_ABI_VERSION,
        struct_size: std::mem::size_of::<RawTrialOptions>() as u32,
        workspace_dir: std::ptr::null(),
        argv: std::ptr::null(),
        argc: 0,
        max_mutated_bytes: DEFAULT_MAX_MUTATED_BYTES as u64,
        max_network_calls: DEFAULT_MAX_NETWORK_CALLS as u64,
        auto_commit_threshold: DEFAULT_AUTO_COMMIT_THRESHOLD,
        minimum_security_level: DryexecSecurityLevel::Process as u32,
        rootless: 0,
        timeout_ms: DEFAULT_TIMEOUT_MS,
        max_stdout_bytes: DEFAULT_STDIO_CAPTURE_BYTES as u64,
        max_stderr_bytes: DEFAULT_STDIO_CAPTURE_BYTES as u64,
        max_workspace_bytes: 0,
        max_capture_bytes: MAX_DIFF_CAPTURE_BYTES,
        max_processes: 0,
        tracked_memory_bytes: 0,
        enforced_memory_limit_bytes: 0,
        mock_endpoints: std::ptr::null(),
        mock_endpoint_count: 0,
        reserved: [0; 8],
    }
}

fn default_options() -> DryexecTrialOptions {
    DryexecTrialOptions {
        abi_version: DRYEXEC_ABI_VERSION,
        struct_size: std::mem::size_of::<DryexecTrialOptions>() as u32,
        workspace_dir: std::ptr::null(),
        argv: std::ptr::null(),
        argc: 0,
        max_mutated_bytes: DEFAULT_MAX_MUTATED_BYTES as u64,
        max_network_calls: DEFAULT_MAX_NETWORK_CALLS as u64,
        auto_commit_threshold: DEFAULT_AUTO_COMMIT_THRESHOLD,
        minimum_security_level: DryexecSecurityLevel::Process,
        rootless: false,
        timeout_ms: DEFAULT_TIMEOUT_MS,
        max_stdout_bytes: DEFAULT_STDIO_CAPTURE_BYTES as u64,
        max_stderr_bytes: DEFAULT_STDIO_CAPTURE_BYTES as u64,
        max_workspace_bytes: 0,
        max_capture_bytes: MAX_DIFF_CAPTURE_BYTES,
        max_processes: 0,
        tracked_memory_bytes: 0,
        enforced_memory_limit_bytes: 0,
        mock_endpoints: std::ptr::null(),
        mock_endpoint_count: 0,
        reserved: [0; 8],
    }
}

/// Initialize a `DryexecTrialOptions` buffer (or legacy v1 prefix) with calibrated defaults.
///
/// Preserves the `0.5` risk threshold, `30_000ms` timeout, and bounded `1 MiB` stdio limits.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_trial_options_init(
    opts: *mut DryexecTrialOptions,
    struct_size: usize,
) -> DryexecStatus {
    if opts.is_null() {
        return DryexecStatus::InvalidArgument;
    }
    let full_size = std::mem::size_of::<DryexecTrialOptions>();
    if struct_size != MIN_V1_OPTIONS_SIZE && struct_size != full_size {
        return DryexecStatus::AbiMismatch;
    }
    let mut defaults = default_options();
    defaults.abi_version = DRYEXEC_ABI_VERSION;
    defaults.struct_size = struct_size as u32;
    // SAFETY: Caller provides at least `struct_size` writable bytes at `opts`, and `struct_size`
    // is verified to be either `MIN_V1_OPTIONS_SIZE` or `size_of::<DryexecTrialOptions>()`.
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&defaults as *const DryexecTrialOptions).cast::<u8>(),
            opts.cast::<u8>(),
            struct_size,
        );
    }
    DryexecStatus::Ok
}

/// Probe native host isolation capabilities.
#[unsafe(no_mangle)]
pub extern "C" fn dryexec_capabilities() -> DryexecCapabilities {
    let caps = probe_capabilities();
    DryexecCapabilities {
        abi_version: DRYEXEC_ABI_VERSION,
        struct_size: std::mem::size_of::<DryexecCapabilities>() as u32,
        has_landlock: caps.has_landlock,
        has_userns: caps.has_userns,
        has_seatbelt: caps.has_seatbelt,
        max_security_level: caps.max_security_level.into(),
    }
}

pub(crate) fn parse_trial_options(
    opts: *const DryexecTrialOptions,
    out_err: *mut *mut DryexecError,
) -> Result<TrialConfig, DryexecStatus> {
    if opts.is_null() {
        write_error_out(
            out_err,
            DryexecError::from_parts(DryexecStatus::InvalidArgument, "opts must not be NULL"),
        );
        return Err(DryexecStatus::InvalidArgument);
    }

    let raw_bytes = opts.cast::<u8>();
    // SAFETY: Non-NULL `opts` begins with `abi_version` and `struct_size` per v1+ header contract.
    let abi_version = unsafe { std::ptr::read_unaligned(raw_bytes.cast::<u32>()) };
    // SAFETY: Reading `struct_size` header field at fixed offset within v1+ header.
    let struct_size = unsafe {
        std::ptr::read_unaligned(
            raw_bytes
                .add(std::mem::offset_of!(DryexecTrialOptions, struct_size))
                .cast::<u32>(),
        )
    } as usize;

    let full_size = std::mem::size_of::<DryexecTrialOptions>();
    if abi_version != DRYEXEC_ABI_VERSION
        || (struct_size != MIN_V1_OPTIONS_SIZE && struct_size != full_size)
    {
        write_error_out(
            out_err,
            DryexecError::from_parts(
                DryexecStatus::AbiMismatch,
                format!(
                    "Incompatible DryexecTrialOptions ABI/size (got abi={abi_version}, size={struct_size}; expected abi={DRYEXEC_ABI_VERSION}, size in {{{MIN_V1_OPTIONS_SIZE}, {full_size}}})"
                ),
            ),
        );
        return Err(DryexecStatus::AbiMismatch);
    }

    let mut local = default_raw_options();
    // SAFETY: Copying into POD `RawTrialOptions` avoids UB on invalid C `enum` / `bool` bytes;
    // `struct_size` was validated above against the caller's struct prefix size.
    unsafe {
        std::ptr::copy_nonoverlapping(
            raw_bytes,
            (&mut local as *mut RawTrialOptions).cast::<u8>(),
            struct_size,
        );
    }

    if local.reserved.iter().any(|&word| word != 0) {
        write_error_out(
            out_err,
            DryexecError::from_parts(
                DryexecStatus::AbiMismatch,
                "reserved fields in DryexecTrialOptions must be zeroed",
            ),
        );
        return Err(DryexecStatus::AbiMismatch);
    }

    let security_level =
        DryexecSecurityLevel::try_from(local.minimum_security_level).map_err(|()| {
            write_error_out(
                out_err,
                DryexecError::from_parts(
                    DryexecStatus::InvalidArgument,
                    format!(
                        "Invalid minimum_security_level discriminant: {}",
                        local.minimum_security_level
                    ),
                ),
            );
            DryexecStatus::InvalidArgument
        })?;

    if local.rootless > 1 {
        write_error_out(
            out_err,
            DryexecError::from_parts(
                DryexecStatus::InvalidArgument,
                format!("Invalid rootless boolean byte: {}", local.rootless),
            ),
        );
        return Err(DryexecStatus::InvalidArgument);
    }
    let rootless = local.rootless == 1;

    if !local.auto_commit_threshold.is_finite()
        || !(0.0..=1.0).contains(&local.auto_commit_threshold)
    {
        write_error_out(
            out_err,
            DryexecError::from_parts(
                DryexecStatus::InvalidArgument,
                format!(
                    "auto_commit_threshold must be finite in [0.0, 1.0], got {}",
                    local.auto_commit_threshold
                ),
            ),
        );
        return Err(DryexecStatus::InvalidArgument);
    }

    let workspace_dir = if local.workspace_dir.is_null() {
        None
    } else {
        let ws_str = cstr_to_utf8(local.workspace_dir, "workspace_dir", out_err)?;
        if ws_str.is_empty() {
            write_error_out(
                out_err,
                DryexecError::from_parts(
                    DryexecStatus::InvalidArgument,
                    "workspace_dir must not be empty when non-NULL",
                ),
            );
            return Err(DryexecStatus::InvalidArgument);
        }
        Some(PathBuf::from(ws_str))
    };

    if local.argc == 0 || local.argv.is_null() {
        write_error_out(
            out_err,
            DryexecError::from_parts(
                DryexecStatus::InvalidArgument,
                "argv must be non-NULL and argc must be >= 1",
            ),
        );
        return Err(DryexecStatus::InvalidArgument);
    }
    if local.argc > (isize::MAX as usize / std::mem::size_of::<*const c_char>()) {
        write_error_out(
            out_err,
            DryexecError::from_parts(
                DryexecStatus::InvalidArgument,
                "argc exceeds addressable range",
            ),
        );
        return Err(DryexecStatus::InvalidArgument);
    }

    let mut argv = Vec::with_capacity(local.argc);
    for idx in 0..local.argc {
        // SAFETY: `local.argv` points to at least `local.argc` entries verified above.
        let arg_ptr = unsafe { *local.argv.add(idx) };
        if arg_ptr.is_null() {
            write_error_out(
                out_err,
                DryexecError::from_parts(
                    DryexecStatus::InvalidArgument,
                    format!("argv[{idx}] is NULL"),
                ),
            );
            return Err(DryexecStatus::InvalidArgument);
        }
        argv.push(cstr_to_utf8(arg_ptr, "argv entry", out_err)?);
    }

    let mock_endpoints = if local.mock_endpoint_count > 0 {
        if local.mock_endpoints.is_null() {
            write_error_out(
                out_err,
                DryexecError::from_parts(
                    DryexecStatus::InvalidArgument,
                    "mock_endpoint_count > 0 with NULL mock_endpoints",
                ),
            );
            return Err(DryexecStatus::InvalidArgument);
        }
        if local.mock_endpoint_count
            > (isize::MAX as usize / std::mem::size_of::<DryexecMockEndpoint>())
        {
            write_error_out(
                out_err,
                DryexecError::from_parts(
                    DryexecStatus::InvalidArgument,
                    "mock_endpoint_count exceeds addressable range",
                ),
            );
            return Err(DryexecStatus::InvalidArgument);
        }
        let mut schema = NetworkMockSchema::new();
        for idx in 0..local.mock_endpoint_count {
            // SAFETY: `local.mock_endpoints` points to `local.mock_endpoint_count` structs.
            let ep = unsafe { &*local.mock_endpoints.add(idx) };
            if ep.struct_size as usize != std::mem::size_of::<DryexecMockEndpoint>() {
                write_error_out(
                    out_err,
                    DryexecError::from_parts(
                        DryexecStatus::AbiMismatch,
                        format!("mock_endpoints[{idx}] struct_size mismatch"),
                    ),
                );
                return Err(DryexecStatus::AbiMismatch);
            }
            if ep.method.is_null() || ep.path.is_null() {
                write_error_out(
                    out_err,
                    DryexecError::from_parts(
                        DryexecStatus::InvalidArgument,
                        format!("mock_endpoints[{idx}] method/path must be non-NULL"),
                    ),
                );
                return Err(DryexecStatus::InvalidArgument);
            }
            let method = cstr_to_utf8(ep.method, "mock_endpoints.method", out_err)?;
            let path = cstr_to_utf8(ep.path, "mock_endpoints.path", out_err)?;
            let content_type = if ep.content_type.is_null() {
                "application/json".to_string()
            } else {
                cstr_to_utf8(ep.content_type, "mock_endpoints.content_type", out_err)?
            };
            let body = if ep.body_len == 0 {
                Vec::new()
            } else if ep.body.is_null() || ep.body_len > isize::MAX as usize {
                write_error_out(
                    out_err,
                    DryexecError::from_parts(
                        DryexecStatus::InvalidArgument,
                        format!("mock_endpoints[{idx}] invalid body pointer/length"),
                    ),
                );
                return Err(DryexecStatus::InvalidArgument);
            } else {
                // SAFETY: `ep.body` is non-NULL with `ep.body_len <= isize::MAX`.
                unsafe { std::slice::from_raw_parts(ep.body, ep.body_len) }.to_vec()
            };

            let mut headers = HashMap::new();
            headers.insert("Content-Type".to_string(), content_type);
            schema.register_endpoint(
                &method,
                &path,
                MockResponse {
                    status_code: ep.status_code,
                    headers,
                    body,
                    latency_ms: ep.latency_ms,
                    jitter_ms: ep.jitter_ms,
                },
            );
        }
        Some(schema)
    } else {
        None
    };

    let convert_u64 = |val: u64, field: &str| -> Result<usize, DryexecStatus> {
        usize::try_from(val).map_err(|_| {
            write_error_out(
                out_err,
                DryexecError::from_parts(
                    DryexecStatus::InvalidArgument,
                    format!("{field} ({val}) overflows platform usize"),
                ),
            );
            DryexecStatus::InvalidArgument
        })
    };

    let mut cfg = TrialConfig::new(workspace_dir, argv);
    cfg.mock_endpoints = mock_endpoints;
    cfg.max_mutated_bytes = convert_u64(local.max_mutated_bytes, "max_mutated_bytes")?;
    cfg.max_network_calls = convert_u64(local.max_network_calls, "max_network_calls")?;
    cfg.auto_commit_threshold = local.auto_commit_threshold;
    cfg.minimum_security_level = security_level.into();
    cfg.rootless = rootless;
    cfg.limits = ResourceLimits {
        timeout_ms: (local.timeout_ms > 0).then_some(local.timeout_ms),
        max_stdout_bytes: (local.max_stdout_bytes > 0)
            .then(|| convert_u64(local.max_stdout_bytes, "max_stdout_bytes"))
            .transpose()?,
        max_stderr_bytes: (local.max_stderr_bytes > 0)
            .then(|| convert_u64(local.max_stderr_bytes, "max_stderr_bytes"))
            .transpose()?,
        max_workspace_bytes: (local.max_workspace_bytes > 0).then_some(local.max_workspace_bytes),
        max_capture_bytes: if local.max_capture_bytes > 0 {
            local.max_capture_bytes
        } else {
            MAX_DIFF_CAPTURE_BYTES
        },
        max_processes: (local.max_processes > 0).then_some(local.max_processes),
        tracked_memory_bytes: convert_u64(local.tracked_memory_bytes, "tracked_memory_bytes")?,
        enforced_memory_limit_bytes: (local.enforced_memory_limit_bytes > 0)
            .then_some(local.enforced_memory_limit_bytes),
    };

    Ok(cfg)
}

fn cstr_to_utf8(
    ptr: *const c_char,
    label: &str,
    out_err: *mut *mut DryexecError,
) -> Result<String, DryexecStatus> {
    // SAFETY: Every call site checks `!ptr.is_null()` before invoking `cstr_to_utf8`.
    let raw = unsafe { CStr::from_ptr(ptr) };
    raw.to_str().map(str::to_string).map_err(|e| {
        write_error_out(
            out_err,
            DryexecError::from_parts(
                DryexecStatus::InvalidArgument,
                format!("{label} is not valid UTF-8: {e}"),
            ),
        );
        DryexecStatus::InvalidArgument
    })
}
