//! PyO3 FFI bridge for dry-exec / dex ephemeral execution boundary.

#![cfg_attr(not(test), deny(clippy::unwrap_used))]

#[cfg(all(not(target_os = "linux"), not(target_os = "macos")))]
compile_error!(
    "dry-exec requires Linux kernel primitives (namespaces, seccomp-bpf, soft-dirty pagemap) or macOS kernel primitives (Seatbelt, APFS clonefile)."
);

use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};
use std::collections::HashMap;
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::Command;
use std::sync::Arc;

fn send_mock_http_request(port: u16, method: &str, path: &str, body: &str) {
    if let Ok(mut stream) = std::net::TcpStream::connect(format!("127.0.0.1:{port}")) {
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(req.as_bytes());
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp);
    }
}

fn make_syscall_err(py: Python<'_>, syscall_nr: u32, instruction_pointer: u64) -> PyResult<PyErr> {
    let py_err = SyscallBoundaryError::new_err(format!(
        "Boundary breach intercepted: code {syscall_nr} at instruction pointer {instruction_pointer:#x}"
    ));
    let value = py_err.value(py);
    value.setattr("syscall_nr", syscall_nr)?;
    value.setattr("instruction_pointer", instruction_pointer)?;
    Ok(py_err)
}

fn map_trial_error(py: Python<'_>, err: dry_exec_core::trial::TrialError) -> PyResult<PyErr> {
    use dry_exec_core::trial::TrialError;
    match err {
        TrialError::InvalidArgument(msg) => Ok(SchemaViolationError::new_err(msg)),
        TrialError::IsolationSetup(msg) => Ok(IsolationSetupError::new_err(msg)),
        TrialError::SyscallViolation {
            syscall_nr,
            instruction_pointer,
        } => make_syscall_err(py, syscall_nr, instruction_pointer),
        TrialError::Timeout { timeout_ms } => Ok(IsolationSetupError::new_err(format!(
            "Execution timed out after {timeout_ms}ms and process tree was terminated"
        ))),
        TrialError::DeltaComputation(msg) => Ok(StateDeltaComputationError::new_err(msg)),
        TrialError::EscalationRequired(msg)
        | TrialError::WorkspaceConflict(msg)
        | TrialError::InvalidState(msg) => Ok(pyo3::exceptions::PyRuntimeError::new_err(msg)),
        TrialError::CommitFailed {
            reason,
            recovery_needed,
            journal_path,
        } => {
            let detail = match journal_path {
                Some(path) => format!(
                    "{reason} (recovery_needed={recovery_needed}, recovery_journal_path={})",
                    path.display()
                ),
                None => format!("{reason} (recovery_needed={recovery_needed})"),
            };
            Ok(pyo3::exceptions::PyRuntimeError::new_err(detail))
        }
    }
}

fn validate_thresholds_raw(decision_thresholds: Option<(usize, usize, f32)>) -> Result<(), String> {
    if let Some((_, _, threshold)) = decision_thresholds
        && (!threshold.is_finite() || !(0.0..=1.0).contains(&threshold))
    {
        return Err(format!(
            "auto_commit_threshold must be finite and within [0.0, 1.0], got {threshold}"
        ));
    }
    Ok(())
}

fn validate_thresholds(decision_thresholds: Option<(usize, usize, f32)>) -> PyResult<()> {
    validate_thresholds_raw(decision_thresholds).map_err(SchemaViolationError::new_err)
}

#[cfg(target_os = "macos")]
fn detect_python_runtime_paths(
    py: Python<'_>,
    command: Option<&[String]>,
) -> PyResult<(Vec<PathBuf>, Vec<PathBuf>)> {
    let sys = py.import("sys")?;
    let executable: String = sys.getattr("executable")?.extract()?;
    let executable =
        std::fs::canonicalize(&executable).unwrap_or_else(|_| PathBuf::from(executable));
    let selected = command
        .and_then(|argv| argv.first())
        .and_then(|program| std::fs::canonicalize(program).ok());
    if selected.as_ref() != Some(&executable) {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut roots = Vec::new();
    for name in ["prefix", "base_prefix", "exec_prefix", "base_exec_prefix"] {
        let path: String = sys.getattr(name)?.extract()?;
        let path = std::fs::canonicalize(&path).unwrap_or_else(|_| PathBuf::from(path));
        if !roots.contains(&path) {
            roots.push(path);
        }
    }
    if let Ok(base_exec) = sys.getattr("_base_executable")
        && let Ok(path) = base_exec.extract::<String>()
    {
        let path = std::fs::canonicalize(&path).unwrap_or_else(|_| PathBuf::from(path));
        if let Some(parent) = path.parent()
            && !roots.contains(&parent.to_path_buf())
        {
            roots.push(parent.to_path_buf());
        }
    }
    let mut exec_paths = vec![executable];
    exec_paths.extend(roots.iter().cloned());
    Ok((roots, exec_paths))
}

#[cfg(not(target_os = "macos"))]
fn detect_python_runtime_paths(
    _py: Python<'_>,
    _command: Option<&[String]>,
) -> PyResult<(Vec<PathBuf>, Vec<PathBuf>)> {
    Ok((Vec::new(), Vec::new()))
}

/// Shared Rust-core workspace trial handle backing Python `Trial` commits and rollbacks.
#[pyclass(name = "NativeTrial")]
struct PyNativeTrial {
    handle: Arc<dry_exec_core::trial::TrialHandle>,
}

#[pymethods]
impl PyNativeTrial {
    #[getter]
    fn scratch_dir(&self) -> String {
        self.handle.scratch_dir().to_string_lossy().into_owned()
    }

    #[getter]
    fn recovery_journal_path(&self) -> Option<String> {
        self.handle
            .recovery_journal_path()
            .map(|p| p.to_string_lossy().into_owned())
    }

    #[getter]
    fn state(&self) -> &'static str {
        match self.handle.state() {
            dry_exec_core::trial::TrialState::Running => "running",
            dry_exec_core::trial::TrialState::PendingReview => "pending_review",
            dry_exec_core::trial::TrialState::Committing => "committing",
            dry_exec_core::trial::TrialState::Committed => "committed",
            dry_exec_core::trial::TrialState::RolledBack => "rolled_back",
            dry_exec_core::trial::TrialState::Failed => "failed",
            dry_exec_core::trial::TrialState::RecoveryNeeded => "recovery_needed",
        }
    }

    #[pyo3(signature = (force=false))]
    fn commit(&self, py: Python<'_>, force: bool) -> PyResult<()> {
        let auth = if force {
            dry_exec_core::trial::CommitAuthorization::ApproveEscalated
        } else {
            dry_exec_core::trial::CommitAuthorization::Normal
        };
        let handle = Arc::clone(&self.handle);
        let res = py.detach(move || handle.commit(auth));
        match res {
            Ok(()) => Ok(()),
            Err(err) => Err(map_trial_error(py, err)?),
        }
    }

    fn rollback(&self, py: Python<'_>) -> PyResult<()> {
        let handle = Arc::clone(&self.handle);
        let res = py.detach(move || handle.rollback());
        match res {
            Ok(()) => Ok(()),
            Err(err) => Err(map_trial_error(py, err)?),
        }
    }
}

fn run_core_trial(
    py: Python<'_>,
    memory_size: usize,
    mock_endpoints: Option<Vec<PyMockEndpointTuple>>,
    decision_thresholds: Option<(usize, usize, f32)>,
    argv: Vec<String>,
    workspace_dir: Option<PathBuf>,
    rootless: bool,
) -> PyResult<dry_exec_core::trial::TrialHandle> {
    validate_thresholds(decision_thresholds)?;
    let (extra_read_paths, extra_exec_paths) =
        detect_python_runtime_paths(py, Some(argv.as_slice()))?;

    let mut cfg = dry_exec_core::trial::TrialConfig::new(workspace_dir, argv);
    cfg.mock_endpoints = mock_endpoints.map(build_network_schema);
    if let Some((max_bytes, max_net, threshold)) = decision_thresholds {
        cfg.max_mutated_bytes = max_bytes;
        cfg.max_network_calls = max_net;
        cfg.auto_commit_threshold = threshold;
    }
    cfg.rootless = rootless;
    cfg.extra_read_paths = extra_read_paths;
    cfg.extra_exec_paths = extra_exec_paths;
    cfg.limits.tracked_memory_bytes = memory_size;

    match py.detach(move || dry_exec_core::trial::run_workspace_trial(&cfg)) {
        Ok(handle) => Ok(handle),
        Err(err) => Err(map_trial_error(py, err)?),
    }
}

/// Execute an isolated workspace trial using the shared `dry_exec_core::trial` engine.
#[allow(clippy::too_many_arguments)]
#[pyfunction]
#[pyo3(signature = (action_json, memory_size, mock_endpoints=None, decision_thresholds=None, command=None, allowed_targets=None, workspace_dir=None, rootless=false))]
fn run_native_trial(
    py: Python<'_>,
    action_json: String,
    memory_size: usize,
    mock_endpoints: Option<Vec<PyMockEndpointTuple>>,
    decision_thresholds: Option<(usize, usize, f32)>,
    command: Option<Vec<String>>,
    allowed_targets: Option<Vec<String>>,
    workspace_dir: Option<String>,
    rootless: bool,
) -> PyResult<(Py<PyAny>, PyNativeTrial)> {
    validate_action_json(py, &action_json, allowed_targets.as_deref())?;
    let argv = command.filter(|vec| !vec.is_empty()).ok_or_else(|| {
        SchemaViolationError::new_err("run_native_trial requires a non-empty command vector")
    })?;
    let handle = run_core_trial(
        py,
        memory_size,
        mock_endpoints,
        decision_thresholds,
        argv,
        workspace_dir.map(PathBuf::from),
        rootless,
    )?;
    let dict = delta_to_pydict(py, handle.delta(), handle.decision(), decision_thresholds)?;
    Ok((
        dict,
        PyNativeTrial {
            handle: Arc::new(handle),
        },
    ))
}

/// Recover interrupted transaction journals inside `workspace_dir`.
#[pyfunction]
fn recover_workspace_journals(workspace_dir: &str) -> PyResult<usize> {
    dry_exec_core::trial::recover_workspace_journals(std::path::Path::new(workspace_dir))
        .map_err(pyo3::exceptions::PyRuntimeError::new_err)
}

/// Schema-driven mock endpoint tuple: (method, path, status, headers, body, latency_ms, jitter_ms).
type PyMockEndpointTuple = (
    String,
    String,
    u16,
    HashMap<String, String>,
    Vec<u8>,
    u64,
    u64,
);

fn build_network_schema(
    endpoints: Vec<PyMockEndpointTuple>,
) -> dry_exec_core::delta::NetworkMockSchema {
    use dry_exec_core::delta::{MockResponse, NetworkMockSchema};

    let mut schema = NetworkMockSchema::new();
    for (method, path, status_code, headers, body, latency_ms, jitter_ms) in endpoints {
        schema.register_endpoint(
            method,
            path,
            MockResponse {
                status_code,
                headers,
                body,
                latency_ms,
                jitter_ms,
            },
        );
    }
    schema
}

#[cfg(target_os = "linux")]
fn new_temp_capture_file(label: &str) -> Result<tempfile::NamedTempFile, BoundaryFailure> {
    tempfile::Builder::new()
        .prefix(&format!("dry_exec_{label}_"))
        .tempfile()
        .map_err(|e| BoundaryFailure::IsolationSetup(format!("capture file error: {e}")))
}

#[cfg(target_os = "linux")]
fn read_capture_file_bounded(
    file: &mut tempfile::NamedTempFile,
    cap: usize,
) -> Result<(Vec<u8>, bool), BoundaryFailure> {
    use std::io::{Seek, SeekFrom};
    let mut bytes = Vec::new();
    file.as_file()
        .seek(SeekFrom::Start(0))
        .map_err(|e| BoundaryFailure::DeltaComputation(format!("capture seek error: {e}")))?;
    file.as_file()
        .take(cap.saturating_add(1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| BoundaryFailure::DeltaComputation(format!("capture read error: {e}")))?;
    let truncated = bytes.len() > cap;
    if truncated {
        bytes.truncate(cap);
    }
    Ok((bytes, truncated))
}

fn new_temp_directory(label: &str) -> Result<tempfile::TempDir, BoundaryFailure> {
    tempfile::Builder::new()
        .prefix(&format!("dry_exec_{label}_"))
        .tempdir()
        .map_err(|e| BoundaryFailure::IsolationSetup(format!("snapshot tempdir error: {e}")))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BoundaryFailure {
    SyscallViolation {
        syscall_nr: u32,
        instruction_pointer: u64,
    },
    DeltaComputation(String),
    IsolationSetup(String),
}

create_exception!(_dry_exec_ffi, IsolationSetupError, PyException);
create_exception!(_dry_exec_ffi, SyscallBoundaryError, PyException);
create_exception!(_dry_exec_ffi, StateDeltaComputationError, PyException);
create_exception!(_dry_exec_ffi, SchemaViolationError, PyException);

enum ActionValidationError {
    InvalidFormat(String),
    UnauthorizedTarget { target: String },
}

fn validate_action_json_raw(
    action_json: &str,
    allowed_targets: Option<&[String]>,
) -> Result<(), ActionValidationError> {
    let value: serde_json::Value = serde_json::from_str(action_json).map_err(|error| {
        ActionValidationError::InvalidFormat(format!("Action payload is not valid JSON: {error}"))
    })?;
    let object = value.as_object().ok_or_else(|| {
        ActionValidationError::InvalidFormat("Action payload must be a JSON object".into())
    })?;

    let required_string = |field: &str| -> Result<String, ActionValidationError> {
        object
            .get(field)
            .and_then(|value| value.as_str())
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| {
                ActionValidationError::InvalidFormat(format!(
                    "Action is missing required string field '{field}'"
                ))
            })
    };

    let _action_id = required_string("action_id")?;
    let target_resource = required_string("target_resource")?;
    let _mutation_type = required_string("mutation_type")?;
    if !object
        .get("payload")
        .map(|value| value.is_object())
        .unwrap_or(false)
    {
        return Err(ActionValidationError::InvalidFormat(
            "Action field 'payload' must be a JSON object".into(),
        ));
    }

    if let Some(allowed) = allowed_targets
        && !allowed
            .iter()
            .any(|candidate| candidate == "*" || candidate == &target_resource)
    {
        return Err(ActionValidationError::UnauthorizedTarget {
            target: target_resource,
        });
    }

    Ok(())
}

/// Validate the action on the native side of the FFI boundary.
///
/// Re-checks shape and allowed targets so direct FFI callers cannot bypass Python validation.
fn validate_action_json(
    py: Python<'_>,
    action_json: &str,
    allowed_targets: Option<&[String]>,
) -> PyResult<()> {
    match validate_action_json_raw(action_json, allowed_targets) {
        Ok(()) => Ok(()),
        Err(ActionValidationError::InvalidFormat(msg)) => Err(SchemaViolationError::new_err(msg)),
        Err(ActionValidationError::UnauthorizedTarget { target }) => {
            let error = SchemaViolationError::new_err(format!(
                "Action targeting resource '{target}' violates the native schema boundary"
            ));
            let value = error.value(py);
            value.setattr("invalid_target", target)?;
            value.setattr("violation_type", "unauthorized_mutation_target")?;
            Err(error)
        }
    }
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (action_json, memory_size, tmpfs_path, trigger_blocked_syscall, mock_endpoints=None, request_to_trigger=None, decision_thresholds=None, command=None, allowed_targets=None, workspace_root=None, rootless=false))]
fn execute_isolated_action(
    py: Python<'_>,
    action_json: String,
    memory_size: usize,
    tmpfs_path: String,
    trigger_blocked_syscall: bool,
    mock_endpoints: Option<Vec<PyMockEndpointTuple>>,
    request_to_trigger: Option<(String, String, String)>,
    decision_thresholds: Option<(usize, usize, f32)>,
    command: Option<Vec<String>>,
    allowed_targets: Option<Vec<String>>,
    workspace_root: Option<String>,
    rootless: bool,
) -> PyResult<Py<PyAny>> {
    #[cfg(target_os = "linux")]
    use dry_exec_core::delta::AnonymousMemoryRegion;
    use dry_exec_core::delta::DeltaCoordinator;
    #[cfg(target_os = "linux")]
    use dry_exec_core::delta::{NetworkBoundary, TransparentProxy};

    validate_action_json(py, &action_json, allowed_targets.as_deref())?;
    validate_thresholds(decision_thresholds)?;
    #[cfg(target_os = "linux")]
    let max_network_calls = decision_thresholds
        .map(|(_, max_calls, _)| max_calls)
        .unwrap_or(dry_exec_core::trial::DEFAULT_MAX_NETWORK_CALLS);
    if let Some(argv) = command.as_ref()
        && argv.is_empty()
    {
        return Err(SchemaViolationError::new_err(
            "command must be non-empty when provided",
        ));
    }
    if !trigger_blocked_syscall
        && request_to_trigger.is_none()
        && let Some(workspace) = workspace_root.as_ref()
        && let Some(argv) = command.as_ref()
    {
        let handle = run_core_trial(
            py,
            memory_size,
            mock_endpoints,
            decision_thresholds,
            argv.clone(),
            Some(PathBuf::from(workspace)),
            rootless,
        )?;
        let dict = delta_to_pydict(py, handle.delta(), handle.decision(), decision_thresholds)?;
        let _ = handle.rollback();
        return Ok(dict);
    }
    #[cfg(target_os = "macos")]
    {
        let _ = memory_size;
        if rootless {
            return Err(IsolationSetupError::new_err(
                "Rootless user-namespace isolation is supported only on Linux; unset rootless on macOS",
            ));
        }
    }

    // Only grant virtualenv/interpreter read paths when the command selects the active interpreter.
    #[cfg(target_os = "macos")]
    let python_runtime = {
        let (roots, execs) = detect_python_runtime_paths(py, command.as_deref())?;
        if execs.is_empty() {
            None
        } else {
            Some((roots, execs))
        }
    };

    #[cfg(target_os = "linux")]
    let result: Result<dry_exec_core::delta::StateDelta, BoundaryFailure> = py.detach(|| {
        use dry_exec_core::error::BoundaryExitStatus;
        use dry_exec_core::isolation::{
            MountConfig, NamespaceFlags, ProcessBoundaryConfig, SeccompFilter, SyscallAction,
            execute_isolated_process_with_inspection, landlock_supported,
        };

        if !landlock_supported() {
            return Err(BoundaryFailure::IsolationSetup(
                "Linux filesystem isolation requires Landlock ABI 3 or newer".to_string(),
            ));
        }

        let mut stdout_capture = new_temp_capture_file("stdout")?;
        let mut stderr_capture = new_temp_capture_file("stderr")?;
        let mut status_capture = new_temp_capture_file("status")?;
        let stdout_fd = stdout_capture.as_file().as_raw_fd();
        let stderr_fd = stderr_capture.as_file().as_raw_fd();
        let status_fd = status_capture.as_file().as_raw_fd();
        let command_for_child = command.clone();

        let region = if memory_size > 0 {
            Some(AnonymousMemoryRegion::allocate(memory_size).map_err(|e| {
                BoundaryFailure::IsolationSetup(format!("Memory allocation error: {e}"))
            })?)
        } else {
            None
        };

        let mut coordinator = DeltaCoordinator::new();
        let workspace_path = workspace_root.as_ref().map(PathBuf::from);

        let mut baseline_guard: Option<tempfile::TempDir> = None;
        match workspace_path.as_ref() {
            Some(workspace) => {
                let baseline = new_temp_directory("baseline")?;
                dry_exec_core::delta::clone_directory(workspace, baseline.path()).map_err(|e| {
                    BoundaryFailure::IsolationSetup(format!("Filesystem baseline clone error: {e}"))
                })?;
                coordinator
                    .snapshot_baseline(baseline.path())
                    .map_err(|e| {
                        BoundaryFailure::DeltaComputation(format!(
                            "Filesystem baseline snapshot error: {e}"
                        ))
                    })?;
                baseline_guard = Some(baseline);
            }
            None => coordinator.snapshot_empty(std::path::Path::new(&tmpfs_path)),
        }

        let network_boundary = match mock_endpoints {
            Some(endpoints) => {
                let schema = build_network_schema(endpoints);
                let port = TransparentProxy::reserve_loopback_port().map_err(|e| {
                    BoundaryFailure::IsolationSetup(format!(
                        "Network proxy initialization error: {e}"
                    ))
                })?;
                Some(NetworkBoundary {
                    port,
                    schema,
                    max_captured_requests: max_network_calls,
                })
            }
            None => None,
        };
        let proxy_port = network_boundary.as_ref().map(|boundary| boundary.port);

        let mut filter = if command_for_child.is_some() {
            let command_filter = SeccompFilter::new(SyscallAction::Allow);
            if trigger_blocked_syscall {
                command_filter.trap(libc::SYS_socket)
            } else {
                command_filter
            }
        } else {
            SeccompFilter::new(SyscallAction::Trap).with_baseline_whitelist()
        };
        if request_to_trigger.is_some() {
            filter = filter
                .allow(libc::SYS_socket)
                .allow(libc::SYS_connect)
                .allow(libc::SYS_sendto)
                .allow(libc::SYS_recvfrom)
                .allow(libc::SYS_fcntl);
        }

        let command_cwd = workspace_path
            .clone()
            .unwrap_or_else(|| std::path::PathBuf::from(&tmpfs_path));
        let workspace_for_delta = workspace_path.clone();

        let namespaces = if rootless {
            NamespaceFlags::default() | NamespaceFlags::USER
        } else {
            NamespaceFlags::default()
        };

        let config = ProcessBoundaryConfig {
            namespaces,
            mount_config: MountConfig {
                tmpfs_path: std::path::PathBuf::from(&tmpfs_path),
                mount_sterile_proc: true,
                writable_paths: workspace_path.iter().cloned().collect(),
            },
            seccomp_filter: filter,
            landlock: true,
            network_boundary,
            ..Default::default()
        };

        let raw_ptr = region.as_ref().map(|r| r.as_ptr() as usize).unwrap_or(0);
        let region_len = region.as_ref().map(|r| r.len()).unwrap_or(0);

        let boundary_result = execute_isolated_process_with_inspection(
            &config,
            move || {
                if let Some(argv) = command_for_child {
                    if let Some(program) = argv.first() {
                        let mut process = Command::new(program);
                        process.args(&argv[1..]).current_dir(&command_cwd);
                        if let Some(port) = proxy_port {
                            let proxy = format!("http://127.0.0.1:{port}");
                            process
                                .env("HTTP_PROXY", &proxy)
                                .env("HTTPS_PROXY", &proxy)
                                .env("ALL_PROXY", &proxy)
                                .env("http_proxy", &proxy)
                                .env("https_proxy", &proxy)
                                .env("all_proxy", &proxy)
                                .env("NO_PROXY", "");
                        }
                        let output = process.output();
                        let (stdout, stderr, exit_code) = match output {
                            Ok(output) => (
                                output.stdout,
                                output.stderr,
                                output.status.code().unwrap_or(128),
                            ),
                            Err(error) => (
                                Vec::new(),
                                format!("failed to execute command: {error}\n").into_bytes(),
                                127,
                            ),
                        };
                        // SAFETY: `stdout_fd`, `stderr_fd`, `status_fd` refer to open capture fds
                        // owned by the parent; `ManuallyDrop` avoids closing the descriptors early.
                        unsafe {
                            let mut out =
                                std::mem::ManuallyDrop::new(std::fs::File::from_raw_fd(stdout_fd));
                            let mut err =
                                std::mem::ManuallyDrop::new(std::fs::File::from_raw_fd(stderr_fd));
                            let mut status_file =
                                std::mem::ManuallyDrop::new(std::fs::File::from_raw_fd(status_fd));
                            let _ = out.write_all(&stdout);
                            let _ = err.write_all(&stderr);
                            let _ = write!(&mut *status_file, "{exit_code}");
                            let _ = out.flush();
                            let _ = err.flush();
                        }
                    }
                } else if trigger_blocked_syscall {
                    // SAFETY: Test trigger intentionally exercises `seccomp` trap on `SYS_socket`.
                    unsafe {
                        let _ =
                            libc::syscall(libc::SYS_socket, libc::AF_INET, libc::SOCK_STREAM, 0);
                    }
                } else if let Some((method, path, body)) = request_to_trigger
                    && let Some(port) = proxy_port
                {
                    send_mock_http_request(port, &method, &path, &body);
                } else if raw_ptr > 0 {
                    let payload = [0xDE, 0xAD, 0xBE, 0xEF];
                    if region_len >= payload.len() {
                        let target = raw_ptr as *mut u8;
                        // SAFETY: `target` points to `region_len >= 4` CoW-mapped bytes inherited by fork.
                        unsafe {
                            std::ptr::copy_nonoverlapping(payload.as_ptr(), target, payload.len());
                        }
                    }
                }
            },
            |context| {
                if let Some(proxy) = context.network {
                    coordinator.set_network_proxy(proxy);
                }
                coordinator.compute_full_delta_at(
                    context.child_pid,
                    region.as_ref().map(|r| (r, memory_size)),
                    workspace_for_delta.as_deref(),
                )
            },
        );

        let (status, inspected) = boundary_result.map_err(|e| {
            BoundaryFailure::IsolationSetup(format!("Execution boundary error: {e}"))
        })?;
        drop(baseline_guard);

        match status {
            BoundaryExitStatus::SyscallViolation {
                syscall_nr,
                instruction_pointer,
            } => Err(BoundaryFailure::SyscallViolation {
                syscall_nr,
                instruction_pointer,
            }),
            BoundaryExitStatus::Signaled(sig) => Err(BoundaryFailure::IsolationSetup(format!(
                "Process terminated by signal: {sig}"
            ))),
            BoundaryExitStatus::TimedOut { timeout_ms } => Err(BoundaryFailure::IsolationSetup(
                format!("Execution timed out after {timeout_ms}ms and process tree was terminated"),
            )),
            BoundaryExitStatus::Exited(code) => {
                if code != 0 {
                    return Err(BoundaryFailure::IsolationSetup(format!(
                        "Process exited with status code {code}"
                    )));
                }

                let mut delta = inspected
                    .ok_or_else(|| {
                        BoundaryFailure::DeltaComputation(
                            "Boundary inspection did not execute".to_string(),
                        )
                    })?
                    .map_err(|e| {
                        BoundaryFailure::DeltaComputation(format!("Delta computation error: {e}"))
                    })?;

                let cap = dry_exec_core::trial::DEFAULT_STDIO_CAPTURE_BYTES;
                let (stdout_bytes, stdout_truncated) =
                    read_capture_file_bounded(&mut stdout_capture, cap)?;
                let (stderr_bytes, stderr_truncated) =
                    read_capture_file_bounded(&mut stderr_capture, cap)?;
                let (status_bytes, _) = read_capture_file_bounded(&mut status_capture, 64)?;

                if command.as_ref().is_some_and(|argv| !argv.is_empty()) {
                    delta.stdout = stdout_bytes;
                    delta.stderr = stderr_bytes;
                    delta.stdout_truncated = stdout_truncated;
                    delta.stderr_truncated = stderr_truncated;
                    delta.exit_code = String::from_utf8_lossy(&status_bytes)
                        .trim()
                        .parse()
                        .unwrap_or(127);
                }

                Ok(delta)
            }
        }
    });

    #[cfg(target_os = "macos")]
    let result: Result<dry_exec_core::delta::StateDelta, BoundaryFailure> = py.detach(|| {
        use dry_exec_core::isolation::{
            SeatbeltConfig, execute_macos_command, execute_macos_isolated_process,
            validate_macos_writable_root,
        };

        let mut coordinator = DeltaCoordinator::new();
        let mut owned_ephemeral: Option<tempfile::TempDir> = None;
        let scratch_dir = if let Some(root) = workspace_root.as_ref() {
            validate_macos_writable_root(std::path::Path::new(root), false)
                .map_err(|e| BoundaryFailure::IsolationSetup(e.to_string()))?
        } else if tmpfs_path.is_empty() {
            let tmp = new_temp_directory("ephemeral")?;
            let canon = std::fs::canonicalize(tmp.path()).map_err(|e| {
                BoundaryFailure::IsolationSetup(format!(
                    "Failed to canonicalize macOS sandbox root {:?}: {e}",
                    tmp.path()
                ))
            })?;
            owned_ephemeral = Some(tmp);
            canon
        } else {
            validate_macos_writable_root(std::path::Path::new(&tmpfs_path), true)
                .map_err(|e| BoundaryFailure::IsolationSetup(e.to_string()))?
        };

        std::fs::create_dir_all(&scratch_dir).map_err(|e| {
            BoundaryFailure::IsolationSetup(format!(
                "Failed to prepare macOS sandbox root {scratch_dir:?}: {e}"
            ))
        })?;
        let scratch_dir = std::fs::canonicalize(&scratch_dir).map_err(|e| {
            BoundaryFailure::IsolationSetup(format!(
                "Failed to canonicalize macOS sandbox root {scratch_dir:?}: {e}"
            ))
        })?;

        let baseline_dir = new_temp_directory("baseline")?;
        dry_exec_core::delta::clone_directory(&scratch_dir, baseline_dir.path()).map_err(|e| {
            BoundaryFailure::IsolationSetup(format!("Filesystem baseline snapshot error: {e}"))
        })?;

        let proxy_port = if let Some(endpoints) = mock_endpoints {
            let schema = build_network_schema(endpoints);
            Some(coordinator.start_network_proxy(schema).map_err(|e| {
                BoundaryFailure::IsolationSetup(format!("Network proxy initialization error: {e}"))
            })?)
        } else {
            None
        };

        let mut allowed_write_paths = vec![scratch_dir.clone()];
        if !tmpfs_path.is_empty() {
            let ephemeral_root =
                validate_macos_writable_root(std::path::Path::new(&tmpfs_path), true)
                    .map_err(|e| BoundaryFailure::IsolationSetup(e.to_string()))?;
            if ephemeral_root != scratch_dir {
                allowed_write_paths.push(ephemeral_root);
            }
        }
        let mut seatbelt_config = SeatbeltConfig {
            allowed_write_paths,
            loopback_proxy_port: proxy_port,
            ..SeatbeltConfig::default()
        };
        if let Some((roots, execs)) = &python_runtime {
            seatbelt_config
                .allowed_read_paths
                .extend(roots.iter().cloned());
            seatbelt_config
                .allowed_exec_paths
                .extend(execs.iter().cloned());
        }

        let proxy_url = proxy_port.map(|port| format!("http://127.0.0.1:{port}"));
        let boundary_res = if let Some(argv) = command.as_ref() {
            execute_macos_command(&scratch_dir, &seatbelt_config, argv, proxy_url.as_deref())
                .map(|(code, stdout, stderr)| (code, Some((stdout, stderr))))
        } else {
            execute_macos_isolated_process(&scratch_dir, &seatbelt_config, || {
                if trigger_blocked_syscall {
                    let path = c"/etc/dex_blocked_write.tmp";
                    // SAFETY: Test trigger probes Seatbelt `EPERM` write denial to `/etc`.
                    let res =
                        unsafe { libc::open(path.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o644) };
                    if res < 0 {
                        return 126;
                    }
                    // SAFETY: Closing descriptor just opened when probe unexpectedly succeeded.
                    unsafe {
                        libc::close(res);
                    }
                    return 0;
                }

                if let Some((method, path, body)) = request_to_trigger
                    && let Some(port) = proxy_port
                {
                    send_mock_http_request(port, &method, &path, &body);
                }
                0
            })
            .map(|code| (code, None))
        };

        let (status_code, macos_output) = boundary_res.map_err(|e| {
            BoundaryFailure::IsolationSetup(format!("Execution boundary error: {e}"))
        })?;

        if trigger_blocked_syscall && status_code == 126 {
            return Err(BoundaryFailure::SyscallViolation {
                syscall_nr: 1,
                instruction_pointer: 0,
            });
        }

        if command.is_none() && status_code != 0 && status_code != 126 {
            return Err(BoundaryFailure::IsolationSetup(format!(
                "Process exited with status code {status_code}"
            )));
        }

        let mut delta = coordinator
            .compute_macos_delta(Some(baseline_dir.path()), Some(&scratch_dir))
            .map_err(|e| {
                BoundaryFailure::DeltaComputation(format!("Delta computation error: {e}"))
            })?;
        drop(owned_ephemeral);

        if command.is_some() {
            let (stdout, stderr) = macos_output.unwrap_or_default();
            delta.stdout = stdout;
            delta.stderr = stderr;
            delta.exit_code = status_code;
        }

        Ok(delta)
    });

    match result {
        Ok(delta) => delta_to_pydict(py, &delta, None, decision_thresholds),
        Err(failure) => Err(map_boundary_error(py, failure)?),
    }
}

fn byte_deltas_to_pylist<'py>(
    py: Python<'py>,
    deltas: &[dry_exec_core::delta::ByteDelta],
) -> PyResult<Bound<'py, PyList>> {
    let deltas_list = PyList::empty(py);
    for d in deltas {
        let d_dict = PyDict::new(py);
        d_dict.set_item("offset", d.offset)?;
        d_dict.set_item("original", PyBytes::new(py, &d.original))?;
        d_dict.set_item("mutated", PyBytes::new(py, &d.mutated))?;
        deltas_list.append(d_dict)?;
    }
    Ok(deltas_list)
}

fn delta_to_pydict(
    py: Python<'_>,
    delta: &dry_exec_core::delta::StateDelta,
    existing_receipt: Option<&dry_exec_core::decision::DecisionReceipt>,
    decision_thresholds: Option<(usize, usize, f32)>,
) -> PyResult<Py<PyAny>> {
    use dry_exec_core::decision::{DeltaSummary, Environment, evaluate};

    // System-One decision layer: reuse trial receipt when available, otherwise compute from summary.
    let computed;
    let receipt = match existing_receipt {
        Some(r) => r,
        None => {
            let decision_environment = decision_thresholds
                .map(
                    |(max_mutated_bytes, max_network_calls, max_risk_threshold)| Environment {
                        max_mutated_bytes,
                        max_network_calls,
                        max_risk_threshold,
                    },
                )
                .unwrap_or_default();
            computed = evaluate(&DeltaSummary::from(delta), &decision_environment);
            &computed
        }
    };

    let dict = PyDict::new(py);
    dict.set_item("total_bytes_mutated", delta.total_bytes_mutated)?;
    dict.set_item("schema_breaches", delta.schema_breaches)?;
    dict.set_item("network_calls", delta.network_calls)?;
    let hazard_count = delta
        .fs_mutations
        .iter()
        .filter(|m| m.is_deferred_execution_hazard())
        .count();
    dict.set_item("deferred_execution_hazards", hazard_count)?;
    dict.set_item("duration_nanos", delta.duration_nanos)?;
    dict.set_item("stdout", PyBytes::new(py, &delta.stdout))?;
    dict.set_item("stderr", PyBytes::new(py, &delta.stderr))?;
    dict.set_item("stdout_truncated", delta.stdout_truncated)?;
    dict.set_item("stderr_truncated", delta.stderr_truncated)?;
    dict.set_item("exit_code", delta.exit_code)?;

    let mem_list = PyList::empty(py);
    for page in &delta.memory_mutations {
        let page_dict = PyDict::new(py);
        page_dict.set_item("page_index", page.page_index)?;
        page_dict.set_item("page_address", page.page_address)?;
        page_dict.set_item("deltas", byte_deltas_to_pylist(py, &page.deltas)?)?;
        mem_list.append(page_dict)?;
    }
    dict.set_item("memory_mutations", mem_list)?;

    let fs_list = PyList::empty(py);
    for fs_mut in &delta.fs_mutations {
        let fs_dict = PyDict::new(py);
        fs_dict.set_item(
            "is_deferred_execution_hazard",
            fs_mut.is_deferred_execution_hazard(),
        )?;
        match fs_mut {
            dry_exec_core::delta::FsMutation::Created { path, mode, size } => {
                fs_dict.set_item("mutation_type", "created")?;
                fs_dict.set_item("path", path.to_string_lossy())?;
                fs_dict.set_item("mode", *mode)?;
                fs_dict.set_item("size", *size)?;
            }
            dry_exec_core::delta::FsMutation::Modified {
                path,
                deltas,
                capture,
            } => {
                fs_dict.set_item("mutation_type", "modified")?;
                fs_dict.set_item("path", path.to_string_lossy())?;
                fs_dict.set_item("deltas", byte_deltas_to_pylist(py, deltas)?)?;
                fs_dict.set_item("original_size", capture.original_size)?;
                fs_dict.set_item("mutated_size", capture.mutated_size)?;
                fs_dict.set_item("captured_original_bytes", capture.captured_original_bytes)?;
                fs_dict.set_item("captured_mutated_bytes", capture.captured_mutated_bytes)?;
                fs_dict.set_item("capture_complete", capture.capture_complete)?;
                fs_dict.set_item("truncated", capture.truncated)?;
                fs_dict.set_item(
                    "original_sha256",
                    capture
                        .original_sha256
                        .map(|d| dry_exec_core::delta::digest::hex_encode(&d)),
                )?;
                fs_dict.set_item(
                    "mutated_sha256",
                    capture
                        .mutated_sha256
                        .map(|d| dry_exec_core::delta::digest::hex_encode(&d)),
                )?;
            }
            dry_exec_core::delta::FsMutation::Deleted { path } => {
                fs_dict.set_item("mutation_type", "deleted")?;
                fs_dict.set_item("path", path.to_string_lossy())?;
            }
        }
        fs_list.append(fs_dict)?;
    }
    dict.set_item("fs_mutations", fs_list)?;

    let net_list = PyList::empty(py);
    for net_mut in &delta.network_mutations {
        let net_dict = PyDict::new(py);
        net_dict.set_item("method", &net_mut.method)?;
        net_dict.set_item("url", &net_mut.url)?;
        let h_dict = PyDict::new(py);
        for (k, v) in &net_mut.headers {
            h_dict.set_item(k, v)?;
        }
        net_dict.set_item("headers", h_dict)?;
        net_dict.set_item("request_body", PyBytes::new(py, &net_mut.request_body))?;
        net_dict.set_item("response_status", net_mut.response_status)?;
        net_dict.set_item("response_body", PyBytes::new(py, &net_mut.response_body))?;
        net_list.append(net_dict)?;
    }
    dict.set_item("network_mutations", net_list)?;

    let decision_dict = PyDict::new(py);
    decision_dict.set_item("choice", receipt.choice.as_str())?;
    decision_dict.set_item("risk_score", receipt.risk_score.value())?;
    decision_dict.set_item("noul_trigger", receipt.noul_trigger.as_str())?;
    decision_dict.set_item("reason", &receipt.reason)?;
    dict.set_item("decision", decision_dict)?;

    Ok(dict.into_any().unbind())
}

fn map_boundary_error(py: Python<'_>, failure: BoundaryFailure) -> PyResult<PyErr> {
    match failure {
        BoundaryFailure::SyscallViolation {
            syscall_nr,
            instruction_pointer,
        } => make_syscall_err(py, syscall_nr, instruction_pointer),
        BoundaryFailure::DeltaComputation(msg) => Ok(StateDeltaComputationError::new_err(msg)),
        BoundaryFailure::IsolationSetup(msg) => Ok(IsolationSetupError::new_err(msg)),
    }
}

/// Report native isolation capabilities without executing an action.
#[pyfunction]
fn isolation_capabilities() -> (bool, bool) {
    let caps = dry_exec_core::trial::probe_capabilities();
    (caps.has_landlock, caps.has_userns)
}

/// Clone a directory tree using the platform's copy-on-write primitive.
#[pyfunction]
fn clone_directory(src: &str, dst: &str) -> PyResult<()> {
    dry_exec_core::delta::clone_directory(std::path::Path::new(src), std::path::Path::new(dst))
        .map_err(|e| IsolationSetupError::new_err(format!("Workspace clone error: {e}")))
}

#[pymodule]
fn _dry_exec_ffi(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyNativeTrial>()?;
    m.add_function(wrap_pyfunction!(execute_isolated_action, m)?)?;
    m.add_function(wrap_pyfunction!(run_native_trial, m)?)?;
    m.add_function(wrap_pyfunction!(recover_workspace_journals, m)?)?;
    m.add_function(wrap_pyfunction!(isolation_capabilities, m)?)?;
    m.add_function(wrap_pyfunction!(clone_directory, m)?)?;
    m.add("IsolationSetupError", py.get_type::<IsolationSetupError>())?;
    m.add(
        "SyscallBoundaryError",
        py.get_type::<SyscallBoundaryError>(),
    )?;
    m.add(
        "StateDeltaComputationError",
        py.get_type::<StateDeltaComputationError>(),
    )?;
    m.add(
        "SchemaViolationError",
        py.get_type::<SchemaViolationError>(),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_action_validation_rejects_bad_json_and_unauthorized_target() {
        assert!(matches!(
            validate_action_json_raw("{not json", None),
            Err(ActionValidationError::InvalidFormat(_))
        ));
        assert!(matches!(
            validate_action_json_raw(r#"{"action_id":"a"}"#, None),
            Err(ActionValidationError::InvalidFormat(_))
        ));

        let valid = r#"{"action_id":"a1","target_resource":"db","mutation_type":"write","payload":{"sql":"SELECT 1"}}"#;
        assert!(validate_action_json_raw(valid, Some(&["db".to_string()])).is_ok());
        assert!(validate_action_json_raw(valid, Some(&["*".to_string()])).is_ok());
        assert!(matches!(
            validate_action_json_raw(valid, Some(&["fs".to_string()])),
            Err(ActionValidationError::UnauthorizedTarget { ref target }) if target == "db"
        ));
    }

    #[test]
    fn build_network_schema_preserves_routes_and_allowlists() {
        let ep: PyMockEndpointTuple = (
            "post".to_string(),
            "https://api.example.com/v1/items".to_string(),
            201,
            HashMap::from([("X-Mock".to_string(), "yes".to_string())]),
            b"{}".to_vec(),
            10,
            2,
        );
        let schema = build_network_schema(vec![ep]);
        assert!(schema.allows_host("api.example.com"));
        assert!(!schema.allows_host("other.example.com"));
        assert!(
            schema
                .match_route("POST", "https://api.example.com/v1/items")
                .is_some()
        );
    }

    #[test]
    fn temp_directory_allocates_unique_atomic_dirs() {
        let d1 = new_temp_directory("t").expect("dir1");
        let d2 = new_temp_directory("t").expect("dir2");
        assert_ne!(d1.path(), d2.path());
        assert!(d1.path().is_dir());
    }

    #[test]
    fn threshold_validation_rejects_non_finite_and_out_of_range() {
        assert!(validate_thresholds_raw(None).is_ok());
        assert!(validate_thresholds_raw(Some((1024, 4, 0.0))).is_ok());
        assert!(validate_thresholds_raw(Some((1024, 4, 1.0))).is_ok());
        assert!(validate_thresholds_raw(Some((1024, 4, f32::NAN))).is_err());
        assert!(validate_thresholds_raw(Some((1024, 4, f32::INFINITY))).is_err());
        assert!(validate_thresholds_raw(Some((1024, 4, -0.1))).is_err());
        assert!(validate_thresholds_raw(Some((1024, 4, 1.5))).is_err());
    }

    #[test]
    fn capabilities_probe_matches_core() {
        let core = dry_exec_core::trial::probe_capabilities();
        assert_eq!(
            isolation_capabilities(),
            (core.has_landlock, core.has_userns)
        );
    }
}
