//! Unified cross-platform workspace trial execution orchestrator.

use crate::decision::evaluate;
use crate::delta::digest::sha256_file;
use crate::delta::{clone_directory, DeltaCoordinator, FsMutation, FsSnapshot, StateDelta};
use crate::error::BoundaryExitStatus;
use crate::trial::config::{probe_capabilities, SecurityLevel, TrialConfig};
use crate::trial::lifecycle::{TrialError, TrialHandle};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

/// Execute a workspace trial end-to-end under kernel isolation without applying changes to `workspace_dir`.
pub fn run_workspace_trial(config: &TrialConfig) -> Result<TrialHandle, TrialError> {
    if config.argv.is_empty() {
        return Err(TrialError::InvalidArgument(
            "argv must contain at least the executable program".to_string(),
        ));
    }

    assert_security_level(config.minimum_security_level)?;

    let trial_root = TempDir::new().map_err(|e| {
        TrialError::IsolationSetup(format!("Failed to allocate trial scratch directory: {e}"))
    })?;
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

    let delta = execute_isolated_on_platform(config, &scratch_dir, &ephemeral_dir)?;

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

    let mut baseline_hashes = HashMap::new();
    if let Some(ref ws) = canonical_workspace {
        for mutation in &delta.fs_mutations {
            if let FsMutation::Deleted { path } = mutation {
                let full = ws.join(path);
                if fs::symlink_metadata(&full)
                    .map(|m| m.file_type().is_file())
                    .unwrap_or(false)
                {
                    if let Ok(digest) = sha256_file(&full) {
                        baseline_hashes.insert(path.clone(), digest);
                    }
                }
            }
        }
    }

    let env = config.decision_environment();
    let summary = crate::decision::DeltaSummary::from_state_delta(&delta);
    let receipt = evaluate(&summary, &env);

    Ok(TrialHandle::new(
        delta,
        Some(receipt),
        canonical_workspace,
        scratch_dir,
        trial_root,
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
    let mut total = 0u64;
    if !root.exists() {
        return Ok(0);
    }
    for entry in fs::read_dir(root)? {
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
) -> Result<StateDelta, TrialError> {
    use crate::isolation::{
        execute_macos_command_with_limits, validate_macos_writable_root, MacosCommandLimits,
        SeatbeltConfig,
    };

    let scratch_canonical = validate_macos_writable_root(scratch_dir, false)
        .map_err(|e| TrialError::IsolationSetup(e.to_string()))?;
    let ephemeral_canonical = validate_macos_writable_root(ephemeral_dir, true)
        .map_err(|e| TrialError::IsolationSetup(e.to_string()))?;

    let baseline_dir = TempDir::new().map_err(|e| {
        TrialError::IsolationSetup(format!("Failed creating baseline snapshot dir: {e}"))
    })?;
    clone_directory(&scratch_canonical, baseline_dir.path()).map_err(|e| {
        TrialError::DeltaComputation(format!("Filesystem baseline snapshot failed: {e}"))
    })?;

    let mut coordinator = DeltaCoordinator::new();
    let proxy_port = if let Some(ref schema) = config.mock_endpoints {
        Some(
            coordinator
                .start_network_proxy(schema.clone())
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
                .compute_macos_delta_with_limit(
                    Some(baseline_dir.path()),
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
fn read_bounded_and_unlink(
    file: &mut tempfile::NamedTempFile,
    cap: Option<usize>,
) -> (Vec<u8>, bool) {
    use std::io::{Read, Seek, SeekFrom};
    let mut out = Vec::new();
    let mut truncated = false;
    if file.as_file().seek(SeekFrom::Start(0)).is_ok() {
        let mut buf = [0u8; 8192];
        loop {
            match file.as_file().read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => match cap {
                    Some(limit) => {
                        if out.len() < limit {
                            let take = (limit - out.len()).min(n);
                            out.extend_from_slice(&buf[..take]);
                            if take < n {
                                truncated = true;
                                break;
                            }
                        } else {
                            truncated = true;
                            break;
                        }
                    }
                    None => out.extend_from_slice(&buf[..n]),
                },
            }
        }
    }
    (out, truncated)
}

#[cfg(target_os = "linux")]
fn execute_isolated_on_platform(
    config: &TrialConfig,
    scratch_dir: &Path,
    ephemeral_dir: &Path,
) -> Result<StateDelta, TrialError> {
    use crate::delta::{AnonymousMemoryRegion, NetworkBoundary, TransparentProxy};
    use crate::isolation::{
        execute_isolated_process_with_inspection, landlock_supported, MountConfig, NamespaceFlags,
        ProcessBoundaryConfig, SeccompFilter, SyscallAction,
    };
    use std::io::Write;
    use std::os::unix::io::{AsRawFd, FromRawFd};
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

    let baseline_dir = TempDir::new().map_err(|e| {
        TrialError::IsolationSetup(format!("Failed creating baseline snapshot dir: {e}"))
    })?;
    clone_directory(scratch_dir, baseline_dir.path()).map_err(|e| {
        TrialError::DeltaComputation(format!("Workspace baseline clone failed: {e}"))
    })?;

    let mut coordinator = DeltaCoordinator::new();
    coordinator
        .snapshot_baseline(Some(baseline_dir.path()))
        .map_err(|e| TrialError::DeltaComputation(e.to_string()))?;

    let network_boundary = match config.mock_endpoints.as_ref() {
        Some(schema) => {
            let port = TransparentProxy::reserve_loopback_port().map_err(|e| {
                TrialError::IsolationSetup(format!("Network port reservation failed: {e}"))
            })?;
            Some(NetworkBoundary {
                port,
                schema: schema.clone(),
            })
        }
        None => None,
    };
    let proxy_port = network_boundary.as_ref().map(|b| b.port);

    let namespaces = if config.rootless {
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

            let exit_code = match cmd.spawn() {
                Ok(mut child) => {
                    let out_pipe = child.stdout.take();
                    let err_pipe = child.stderr.take();
                    let t_out = std::thread::spawn(move || {
                        if let Some(p) = out_pipe {
                            drain_pipe_to_fd(p, stdout_fd, max_out_child);
                        }
                    });
                    let t_err = std::thread::spawn(move || {
                        if let Some(p) = err_pipe {
                            drain_pipe_to_fd(p, stderr_fd, max_err_child);
                        }
                    });
                    let status = child.wait().ok().and_then(|s| s.code()).unwrap_or(128);
                    let _ = t_out.join();
                    let _ = t_err.join();
                    status
                }
                Err(error) => {
                    unsafe {
                        let mut err = std::mem::ManuallyDrop::new(fs::File::from_raw_fd(stderr_fd));
                        let _ = writeln!(&mut *err, "failed to execute command: {error}");
                        let _ = err.flush();
                    }
                    127
                }
            };
            unsafe {
                let mut status_file = std::mem::ManuallyDrop::new(fs::File::from_raw_fd(status_fd));
                let _ = write!(&mut *status_file, "{exit_code}");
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
    drop(baseline_dir);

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
                read_bounded_and_unlink(&mut stdout_capture, config.limits.max_stdout_bytes);
            let (stderr, stderr_truncated) =
                read_bounded_and_unlink(&mut stderr_capture, config.limits.max_stderr_bytes);
            let (status_raw, _) = read_bounded_and_unlink(&mut status_capture, Some(64));

            delta.stdout = stdout;
            delta.stderr = stderr;
            delta.stdout_truncated = stdout_truncated;
            delta.stderr_truncated = stderr_truncated;
            delta.exit_code = String::from_utf8_lossy(&status_raw)
                .trim()
                .parse()
                .unwrap_or(127);
            Ok(delta)
        }
    }
}

#[cfg(target_os = "linux")]
fn drain_pipe_to_fd(mut reader: impl std::io::Read, target_fd: i32, cap: Option<usize>) {
    use std::io::Write;
    use std::os::unix::io::FromRawFd;

    let mut sink = unsafe { std::mem::ManuallyDrop::new(fs::File::from_raw_fd(target_fd)) };
    let mut written = 0usize;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if let Some(limit) = cap {
                    // Store up to limit + 1 bytes so parent cleanly detects truncation.
                    let budget = limit.saturating_add(1).saturating_sub(written);
                    if budget > 0 {
                        let take = budget.min(n);
                        let _ = sink.write_all(&buf[..take]);
                        written += take;
                    }
                } else {
                    let _ = sink.write_all(&buf[..n]);
                }
            }
        }
    }
    let _ = sink.flush();
}
