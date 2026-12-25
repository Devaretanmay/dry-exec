//! Unified cross-platform workspace trial execution orchestrator.

use crate::decision::evaluate;
use crate::delta::digest::sha256_file;
use crate::delta::{DeltaCoordinator, FsMutation, FsSnapshot, StateDelta, clone_directory};
use crate::error::BoundaryExitStatus;
use crate::trial::config::{SecurityLevel, TrialConfig, probe_capabilities};
use crate::trial::lifecycle::{TrialError, TrialHandle, remove_tempdir_tolerant};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

struct TolerantTempDir(Option<TempDir>);

impl TolerantTempDir {
    fn new(dir: TempDir) -> Self {
        Self(Some(dir))
    }

    fn path(&self) -> &Path {
        self.0
            .as_ref()
            .expect("temporary directory was taken before use")
            .path()
    }

    fn into_inner(mut self) -> Option<TempDir> {
        self.0.take()
    }
}

impl Drop for TolerantTempDir {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            remove_tempdir_tolerant(dir);
        }
    }
}

/// Execute a workspace trial end-to-end under kernel isolation without applying changes to `workspace_dir`.
pub fn run_workspace_trial(config: &TrialConfig) -> Result<TrialHandle, TrialError> {
    if config.argv.is_empty() {
        return Err(TrialError::InvalidArgument(
            "argv must contain at least the executable program".to_string(),
        ));
    }
    if !config.auto_commit_threshold.is_finite()
        || !(0.0..=1.0).contains(&config.auto_commit_threshold)
    {
        return Err(TrialError::InvalidArgument(format!(
            "auto_commit_threshold must be finite and within [0.0, 1.0], got {}",
            config.auto_commit_threshold
        )));
    }

    #[cfg(target_os = "macos")]
    if config.rootless {
        return Err(TrialError::IsolationSetup(
            "Rootless user-namespace isolation is supported only on Linux; unset rootless on macOS"
                .to_string(),
        ));
    }

    assert_security_level(config.minimum_security_level)?;

    let trial_root = TolerantTempDir::new(TempDir::new().map_err(|e| {
        TrialError::IsolationSetup(format!("Failed to allocate trial scratch directory: {e}"))
    })?);
    let scratch_dir = trial_root.path().join("workspace");
    let ephemeral_dir = trial_root.path().join("ephemeral");
    fs::create_dir_all(&ephemeral_dir).map_err(|e| {
        TrialError::IsolationSetup(format!("Failed to prepare ephemeral root: {e}"))
    })?;

    let (canonical_workspace, baseline_snapshot) = match config.workspace_dir.as_ref() {
        Some(raw_ws) => {
            if !raw_ws.is_dir() {
                return Err(TrialError::IsolationSetup(format!(
                    "workspace_dir does not exist or is not a directory: {}",
                    raw_ws.display()
                )));
            }
            let ws_canonical = fs::canonicalize(raw_ws).map_err(|e| {
                TrialError::IsolationSetup(format!(
                    "Failed to canonicalize workspace_dir {}: {e}",
                    raw_ws.display()
                ))
            })?;
            if let Some(limit) = config.limits.max_workspace_bytes {
                let bytes = directory_byte_size(&ws_canonical).map_err(|e| {
                    TrialError::IsolationSetup(format!("Failed measuring workspace size: {e}"))
                })?;
                if bytes > limit {
                    return Err(TrialError::IsolationSetup(format!(
                        "Workspace size ({bytes} bytes) exceeds configured max_workspace_bytes ({limit} bytes)"
                    )));
                }
            }
            let snapshot = FsSnapshot::capture(&ws_canonical).map_err(|e| {
                TrialError::DeltaComputation(format!("Workspace snapshot failed: {e}"))
            })?;
            clone_directory(&ws_canonical, &scratch_dir)
                .map_err(|e| TrialError::IsolationSetup(format!("Workspace clone failed: {e}")))?;
            (Some(ws_canonical), Some(snapshot))
        }
        None => {
            fs::create_dir_all(&scratch_dir).map_err(|e| {
                TrialError::IsolationSetup(format!("Failed creating empty scratch root: {e}"))
            })?;
            (None, None)
        }
    };

    let mut baseline_hashes = HashMap::new();
    let baseline_capture = if let Some(ref ws) = canonical_workspace {
        let dir = TolerantTempDir::new(TempDir::new().map_err(|e| {
            TrialError::IsolationSetup(format!("Failed allocating baseline workspace dir: {e}"))
        })?);
        clone_directory(&scratch_dir, dir.path()).map_err(|e| {
            TrialError::DeltaComputation(format!("Workspace baseline clone failed: {e}"))
        })?;
        Some((ws, dir))
    } else {
        None
    };

    let delta = execute_isolated_on_platform(
        config,
        &scratch_dir,
        &ephemeral_dir,
        baseline_capture.as_ref().map(|(_, d)| d.path()),
    )?;

    if let Some(limit) = config.limits.max_workspace_bytes {
        let scratch_bytes = directory_byte_size(&scratch_dir).map_err(|e| {
            TrialError::IsolationSetup(format!("Failed measuring post-trial scratch size: {e}"))
        })?;
        if scratch_bytes > limit {
            return Err(TrialError::IsolationSetup(format!(
                "Mutated scratch workspace ({scratch_bytes} bytes) exceeds max_workspace_bytes ({limit} bytes)"
            )));
        }
    }

    // Hash baseline files from the frozen T=0 snapshot so concurrent mutations in `workspace_dir`
    // during trial execution are always detected rather than masked.
    if let Some((_ws, base_dir)) = baseline_capture {
        for mutation in &delta.fs_mutations {
            if let FsMutation::Deleted { path } = mutation {
                let full = base_dir.path().join(path);
                let meta = fs::symlink_metadata(&full).map_err(|e| {
                    TrialError::DeltaComputation(format!(
                        "Failed inspecting baseline deleted target {}: {e}",
                        full.display()
                    ))
                })?;
                if meta.file_type().is_file() {
                    let digest = sha256_file(&full).map_err(|e| {
                        TrialError::DeltaComputation(format!(
                            "Failed hashing baseline deleted target {}: {e}",
                            full.display()
                        ))
                    })?;
                    baseline_hashes.insert(path.clone(), digest);
                }
            }
        }
    }

    let env = config.decision_environment();
    let summary = crate::decision::DeltaSummary::from(&delta);
    let receipt = evaluate(&summary, &env);
    let Some(owned_root) = trial_root.into_inner() else {
        return Err(TrialError::IsolationSetup(
            "Internal error: missing trial scratch directory".to_string(),
        ));
    };

    Ok(TrialHandle::new(
        delta,
        Some(receipt),
        canonical_workspace,
        scratch_dir,
        owned_root,
        baseline_snapshot,
        baseline_hashes,
    ))
}

fn assert_security_level(required: SecurityLevel) -> Result<(), TrialError> {
    let caps = probe_capabilities();
    if required > caps.max_security_level {
        return Err(TrialError::IsolationSetup(format!(
            "Requested security level '{}' exceeds host maximum capability '{}'",
            required.as_str(),
            caps.max_security_level.as_str()
        )));
    }
    Ok(())
}

fn directory_byte_size(root: &Path) -> std::io::Result<u64> {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err),
    };
    let mut total = 0u64;
    for entry in entries {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            total = total.saturating_add(directory_byte_size(&entry.path())?);
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    Ok(total)
}

#[cfg(target_os = "macos")]
fn execute_isolated_on_platform(
    config: &TrialConfig,
    scratch_dir: &Path,
    ephemeral_dir: &Path,
    existing_baseline: Option<&Path>,
) -> Result<StateDelta, TrialError> {
    use crate::isolation::{
        MacosCommandLimits, SeatbeltConfig, execute_macos_command_with_limits,
        validate_macos_writable_root,
    };

    let scratch_canonical = validate_macos_writable_root(scratch_dir, false)
        .map_err(|e| TrialError::IsolationSetup(e.to_string()))?;
    let ephemeral_canonical = validate_macos_writable_root(ephemeral_dir, true)
        .map_err(|e| TrialError::IsolationSetup(e.to_string()))?;

    let mut coordinator = DeltaCoordinator::new();
    match existing_baseline {
        Some(path) => coordinator
            .snapshot_baseline(path)
            .map_err(|e| TrialError::DeltaComputation(e.to_string()))?,
        None => coordinator.snapshot_empty(&scratch_canonical),
    }
    let proxy_port = if let Some(ref schema) = config.mock_endpoints {
        Some(
            coordinator
                .start_network_proxy_with_limit(schema.clone(), config.max_network_calls)
                .map_err(|e| {
                    TrialError::IsolationSetup(format!("Network proxy startup failed: {e}"))
                })?,
        )
    } else {
        None
    };

    let mut allowed_write_paths = vec![scratch_canonical.clone()];
    if ephemeral_canonical != scratch_canonical {
        allowed_write_paths.push(ephemeral_canonical);
    }
    let mut seatbelt_config = SeatbeltConfig {
        allowed_write_paths,
        loopback_proxy_port: proxy_port,
        ..SeatbeltConfig::default()
    };
    seatbelt_config
        .allowed_read_paths
        .extend(config.extra_read_paths.iter().cloned());
    seatbelt_config
        .allowed_exec_paths
        .extend(config.extra_exec_paths.iter().cloned());
    let proxy_url = proxy_port.map(|p| format!("http://127.0.0.1:{p}"));

    let limits = MacosCommandLimits {
        timeout_ms: config.limits.timeout_ms,
        max_stdout_bytes: config.limits.max_stdout_bytes,
        max_stderr_bytes: config.limits.max_stderr_bytes,
        enforced_memory_limit_bytes: config.limits.enforced_memory_limit_bytes,
        max_processes: config.limits.max_processes,
    };

    let outcome = execute_macos_command_with_limits(
        &scratch_canonical,
        &seatbelt_config,
        &config.argv,
        proxy_url.as_deref(),
        &limits,
    )
    .map_err(|e| TrialError::IsolationSetup(format!("Seatbelt execution error: {e}")))?;

    match outcome.status {
        BoundaryExitStatus::TimedOut { timeout_ms } => Err(TrialError::Timeout { timeout_ms }),
        BoundaryExitStatus::SyscallViolation {
            syscall_nr,
            instruction_pointer,
        } => Err(TrialError::SyscallViolation {
            syscall_nr,
            instruction_pointer,
        }),
        BoundaryExitStatus::Signaled(sig) => Err(TrialError::IsolationSetup(format!(
            "Sandboxed command terminated by signal {sig}"
        ))),
        BoundaryExitStatus::Exited(code) => {
            let mut delta = coordinator
                .compute_full_delta_with_limit(
                    0,
                    None,
                    Some(&scratch_canonical),
                    config.limits.max_capture_bytes,
                )
                .map_err(|e| TrialError::DeltaComputation(e.to_string()))?;
            delta.stdout = outcome.stdout;
            delta.stderr = outcome.stderr;
            delta.stdout_truncated = outcome.stdout_truncated;
            delta.stderr_truncated = outcome.stderr_truncated;
            delta.exit_code = code;
            Ok(delta)
        }
    }
}

#[cfg(target_os = "linux")]
fn read_bounded_capture(
    file: &mut tempfile::NamedTempFile,
    cap: Option<usize>,
) -> Result<(Vec<u8>, bool), TrialError> {
    use std::io::{Read, Seek, SeekFrom};
    file.as_file()
        .seek(SeekFrom::Start(0))
        .map_err(|e| TrialError::DeltaComputation(format!("Failed rewinding capture file: {e}")))?;
    let mut out = Vec::new();
    match cap {
        Some(limit) => {
            let read_cap = limit.saturating_add(1) as u64;
            file.as_file()
                .take(read_cap)
                .read_to_end(&mut out)
                .map_err(|e| {
                    TrialError::DeltaComputation(format!("Failed reading capture file: {e}"))
                })?;
            let truncated = out.len() > limit;
            if truncated {
                out.truncate(limit);
            }
            Ok((out, truncated))
        }
        None => {
            file.as_file().read_to_end(&mut out).map_err(|e| {
                TrialError::DeltaComputation(format!("Failed reading capture file: {e}"))
            })?;
            Ok((out, false))
        }
    }
}

#[cfg(target_os = "linux")]
fn execute_isolated_on_platform(
    config: &TrialConfig,
    scratch_dir: &Path,
    ephemeral_dir: &Path,
    existing_baseline: Option<&Path>,
) -> Result<StateDelta, TrialError> {
    use crate::delta::{AnonymousMemoryRegion, NetworkBoundary, TransparentProxy};
    use crate::isolation::{
        MountConfig, NamespaceFlags, ProcessBoundaryConfig, SeccompFilter, SyscallAction,
        execute_isolated_process_with_inspection, landlock_supported,
    };
    use std::io::Write;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, Stdio};

    if !landlock_supported() {
        return Err(TrialError::IsolationSetup(
            "Linux filesystem isolation requires Landlock ABI 3 or newer".to_string(),
        ));
    }

    let mut stdout_capture = tempfile::NamedTempFile::new().map_err(|e| {
        TrialError::IsolationSetup(format!("Failed creating stdout capture file: {e}"))
    })?;
    let mut stderr_capture = tempfile::NamedTempFile::new().map_err(|e| {
        TrialError::IsolationSetup(format!("Failed creating stderr capture file: {e}"))
    })?;
    let mut status_capture = tempfile::NamedTempFile::new().map_err(|e| {
        TrialError::IsolationSetup(format!("Failed creating status capture file: {e}"))
    })?;

    let stdout_fd = stdout_capture.as_file().as_raw_fd();
    let stderr_fd = stderr_capture.as_file().as_raw_fd();
    let status_fd = status_capture.as_file().as_raw_fd();

    let memory_size = config.limits.tracked_memory_bytes;
    let region = if memory_size > 0 {
        Some(AnonymousMemoryRegion::allocate(memory_size).map_err(|e| {
            TrialError::IsolationSetup(format!("Tracked memory allocation failed: {e}"))
        })?)
    } else {
        None
    };

    let mut coordinator = DeltaCoordinator::new();
    match existing_baseline {
        Some(path) => coordinator
            .snapshot_baseline(path)
            .map_err(|e| TrialError::DeltaComputation(e.to_string()))?,
        None => coordinator.snapshot_empty(scratch_dir),
    }

    let network_boundary = match config.mock_endpoints.as_ref() {
        Some(schema) => {
            let port = TransparentProxy::reserve_loopback_port().map_err(|e| {
                TrialError::IsolationSetup(format!("Network port reservation failed: {e}"))
            })?;
            Some(NetworkBoundary {
                port,
                schema: schema.clone(),
                max_captured_requests: config.max_network_calls,
            })
        }
        None => None,
    };
    let proxy_port = network_boundary.as_ref().map(|b| b.port);

    let namespaces =
        if config.rootless || config.minimum_security_level >= SecurityLevel::UsernsLandlock {
            NamespaceFlags::default() | NamespaceFlags::USER
        } else {
            NamespaceFlags::default()
        };

    let boundary_cfg = ProcessBoundaryConfig {
        namespaces,
        mount_config: MountConfig {
            tmpfs_path: ephemeral_dir.to_path_buf(),
            mount_sterile_proc: true,
            writable_paths: vec![scratch_dir.to_path_buf()],
        },
        seccomp_filter: SeccompFilter::new(SyscallAction::Allow),
        landlock: true,
        cgroup_memory_limit: config.limits.enforced_memory_limit_bytes,
        cgroup_pids_limit: config.limits.max_processes,
        timeout_ms: config.limits.timeout_ms,
        network_boundary,
    };

    let argv_child = config.argv.clone();
    let cwd_child = scratch_dir.to_path_buf();
    let scratch_delta = scratch_dir.to_path_buf();
    let max_out_child = config.limits.max_stdout_bytes;
    let max_err_child = config.limits.max_stderr_bytes;
    let max_capture = config.limits.max_capture_bytes;

    let boundary_res = execute_isolated_process_with_inspection(
        &boundary_cfg,
        move || {
            let program = &argv_child[0];
            let mut cmd = Command::new(program);
            cmd.args(&argv_child[1..])
                .current_dir(&cwd_child)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if let Some(port) = proxy_port {
                let proxy = format!("http://127.0.0.1:{port}");
                cmd.env("HTTP_PROXY", &proxy)
                    .env("HTTPS_PROXY", &proxy)
                    .env("ALL_PROXY", &proxy)
                    .env("http_proxy", &proxy)
                    .env("https_proxy", &proxy)
                    .env("all_proxy", &proxy)
                    .env("NO_PROXY", "");
            }

            let status_line = match cmd.spawn() {
                Ok(mut child) => {
                    let out_pipe = child.stdout.take();
                    let err_pipe = child.stderr.take();
                    drain_pipes_with_poll(
                        out_pipe,
                        stdout_fd,
                        max_out_child,
                        err_pipe,
                        stderr_fd,
                        max_err_child,
                    );
                    match child.wait() {
                        Ok(st) => {
                            if let Some(code) = st.code() {
                                format!("EXITED:{code}")
                            } else if let Some(sig) = st.signal() {
                                format!("SIGNALED:{sig}")
                            } else {
                                "EXITED:1".to_string()
                            }
                        }
                        Err(_) => "EXITED:128".to_string(),
                    }
                }
                Err(error) => {
                    // SAFETY: `stderr_fd` is open and inherited from the parent's `NamedTempFile`.
                    unsafe {
                        let mut err = std::mem::ManuallyDrop::new(fs::File::from_raw_fd(stderr_fd));
                        let _ = writeln!(&mut *err, "failed to execute command: {error}");
                        let _ = err.flush();
                    }
                    "EXITED:127".to_string()
                }
            };
            // SAFETY: `status_fd` is open and inherited from the parent's `NamedTempFile`.
            unsafe {
                let mut status_file = std::mem::ManuallyDrop::new(fs::File::from_raw_fd(status_fd));
                let _ = write!(&mut *status_file, "{status_line}");
                let _ = status_file.flush();
            }
        },
        |context| {
            if let Some(proxy) = context.network {
                coordinator.set_network_proxy(proxy);
            }
            coordinator.compute_full_delta_with_limit(
                context.child_pid,
                region.as_ref().map(|r| (r, memory_size)),
                Some(&scratch_delta),
                max_capture,
            )
        },
    )
    .map_err(|e| TrialError::IsolationSetup(format!("Execution boundary error: {e}")))?;

    let (status, inspected) = boundary_res;

    match status {
        BoundaryExitStatus::TimedOut { timeout_ms } => Err(TrialError::Timeout { timeout_ms }),
        BoundaryExitStatus::SyscallViolation {
            syscall_nr,
            instruction_pointer,
        } => Err(TrialError::SyscallViolation {
            syscall_nr,
            instruction_pointer,
        }),
        BoundaryExitStatus::Signaled(sig) => Err(TrialError::IsolationSetup(format!(
            "Process terminated by signal: {sig}"
        ))),
        BoundaryExitStatus::Exited(boundary_exit) => {
            if boundary_exit != 0 {
                return Err(TrialError::IsolationSetup(format!(
                    "Boundary helper exited with status code {boundary_exit}"
                )));
            }
            let mut delta = inspected
                .ok_or_else(|| {
                    TrialError::DeltaComputation("Boundary inspection did not execute".to_string())
                })?
                .map_err(|e| TrialError::DeltaComputation(e.to_string()))?;

            let (stdout, stdout_truncated) =
                read_bounded_capture(&mut stdout_capture, config.limits.max_stdout_bytes)?;
            let (stderr, stderr_truncated) =
                read_bounded_capture(&mut stderr_capture, config.limits.max_stderr_bytes)?;
            let (status_raw, _) = read_bounded_capture(&mut status_capture, Some(64))?;
            let status_text = String::from_utf8_lossy(&status_raw);
            let trimmed = status_text.trim();
            if let Some(sig_str) = trimmed.strip_prefix("SIGNALED:") {
                let sig = sig_str.parse::<i32>().unwrap_or(libc::SIGKILL);
                return Err(TrialError::IsolationSetup(format!(
                    "Sandboxed command terminated by signal {sig}"
                )));
            }
            let exit_code = trimmed
                .strip_prefix("EXITED:")
                .and_then(|s| s.parse::<i32>().ok())
                .ok_or_else(|| {
                    TrialError::IsolationSetup(format!(
                        "Unexpected command exit channel payload: {trimmed:?}"
                    ))
                })?;

            delta.stdout = stdout;
            delta.stderr = stderr;
            delta.stdout_truncated = stdout_truncated;
            delta.stderr_truncated = stderr_truncated;
            delta.exit_code = exit_code;
            Ok(delta)
        }
    }
}

#[cfg(target_os = "linux")]
struct PollPipeDrain {
    reader: fs::File,
    sink: std::mem::ManuallyDrop<fs::File>,
    cap: Option<usize>,
    written: usize,
    open: bool,
}

#[cfg(target_os = "linux")]
impl PollPipeDrain {
    fn new(reader: fs::File, sink_fd: i32, cap: Option<usize>) -> Self {
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let fd = reader.as_raw_fd();
        // SAFETY: `fd` is a valid open pipe file descriptor owned by `reader`.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        // SAFETY: `sink_fd` is open and inherited from the parent's `NamedTempFile`.
        let sink = unsafe { std::mem::ManuallyDrop::new(fs::File::from_raw_fd(sink_fd)) };
        Self {
            reader,
            sink,
            cap,
            written: 0,
            open: true,
        }
    }

    fn drain_available(&mut self) {
        use std::io::{ErrorKind, Read, Write};

        let mut buf = [0u8; 8192];
        while self.open {
            match self.reader.read(&mut buf) {
                Ok(0) => {
                    self.open = false;
                }
                Ok(n) => {
                    if let Some(limit) = self.cap {
                        // Store up to limit + 1 bytes so parent cleanly detects truncation.
                        let budget = limit.saturating_add(1).saturating_sub(self.written);
                        if budget > 0 {
                            let take = budget.min(n);
                            let _ = self.sink.write_all(&buf[..take]);
                            self.written += take;
                        }
                    } else {
                        let _ = self.sink.write_all(&buf[..n]);
                    }
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.open = false;
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn drain_pipes_with_poll(
    out_pipe: Option<std::process::ChildStdout>,
    stdout_fd: i32,
    max_out: Option<usize>,
    err_pipe: Option<std::process::ChildStderr>,
    stderr_fd: i32,
    max_err: Option<usize>,
) {
    use std::io::Write;
    use std::os::unix::io::{AsRawFd, OwnedFd};

    let mut drains = Vec::with_capacity(2);
    if let Some(pipe) = out_pipe {
        drains.push(PollPipeDrain::new(
            fs::File::from(OwnedFd::from(pipe)),
            stdout_fd,
            max_out,
        ));
    }
    if let Some(pipe) = err_pipe {
        drains.push(PollPipeDrain::new(
            fs::File::from(OwnedFd::from(pipe)),
            stderr_fd,
            max_err,
        ));
    }

    while drains.iter().any(|d| d.open) {
        let mut active_indices = Vec::with_capacity(2);
        let mut pollfds = Vec::with_capacity(2);
        for (idx, drain) in drains.iter().enumerate() {
            if drain.open {
                active_indices.push(idx);
                pollfds.push(libc::pollfd {
                    fd: drain.reader.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
        }
        if pollfds.is_empty() {
            break;
        }
        // SAFETY: `pollfds` points to valid stack-owned structs for open descriptors.
        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        for (poll_slot, drain_idx) in active_indices.into_iter().enumerate() {
            if pollfds[poll_slot].revents != 0 {
                drains[drain_idx].drain_available();
            }
        }
    }

    for drain in &mut drains {
        let _ = drain.sink.flush();
    }
}
