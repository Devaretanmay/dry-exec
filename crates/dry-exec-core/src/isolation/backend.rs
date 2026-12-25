//! Pluggable execution backend seam (`LocalOsBackend` today; microVM/cloud backends plug in here).

use crate::delta::{DeltaCoordinator, StateDelta, clone_directory};
use crate::error::IsolationError;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Create an exclusively owned temporary directory under `std::env::temp_dir()`.
pub fn create_exclusive_temp_dir(label: &str) -> Result<PathBuf, IsolationError> {
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| IsolationError::ProcessFailure(format!("clock error: {e}")))?
            .as_nanos();
        let path = std::env::temp_dir().join(format!("dry_exec_{label}_{pid}_{seq}_{nanos}"));
        match std::fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(IsolationError::ProcessFailure(format!(
                    "create temp dir {}: {e}",
                    path.display()
                )));
            }
        }
    }
    Err(IsolationError::ProcessFailure(
        "exhausted retries creating unique temp dir".to_string(),
    ))
}

/// Execution request passed to any [`SandboxBackend`].
pub struct BackendRequest<'a> {
    pub scratch_dir: &'a Path,
    pub command: &'a [String],
    pub proxy_url: Option<&'a str>,
}

/// Isolation backend executing a command against a disposable scratch directory.
pub trait SandboxBackend {
    fn name(&self) -> &'static str;
    fn execute(&self, request: &BackendRequest<'_>) -> Result<StateDelta, IsolationError>;
}

/// Native OS backend: macOS Seatbelt + APFS CoW or Linux namespaces + Landlock + seccomp.
#[derive(Debug, Default, Clone, Copy)]
pub struct LocalOsBackend;

struct OwnedTempDir(PathBuf);

impl OwnedTempDir {
    fn new(label: &str) -> Result<Self, IsolationError> {
        Ok(Self(create_exclusive_temp_dir(label)?))
    }
}

impl Drop for OwnedTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl SandboxBackend for LocalOsBackend {
    fn name(&self) -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "macos-seatbelt"
        }
        #[cfg(target_os = "linux")]
        {
            "linux-ns-landlock"
        }
    }

    fn execute(&self, request: &BackendRequest<'_>) -> Result<StateDelta, IsolationError> {
        let baseline = OwnedTempDir::new("baseline")?;
        clone_directory(request.scratch_dir, &baseline.0).map_err(IsolationError::DeltaError)?;

        #[cfg(target_os = "macos")]
        {
            use crate::isolation::{SeatbeltConfig, execute_macos_command};
            let config = SeatbeltConfig {
                allowed_write_paths: vec![request.scratch_dir.to_path_buf()],
                ..SeatbeltConfig::default()
            };
            let (code, stdout, stderr) = execute_macos_command(
                request.scratch_dir,
                &config,
                request.command,
                request.proxy_url,
            )?;
            let mut delta = DeltaCoordinator::new()
                .compute_macos_delta(Some(&baseline.0), Some(request.scratch_dir))
                .map_err(IsolationError::DeltaError)?;
            delta.exit_code = code;
            delta.stdout = stdout;
            delta.stderr = stderr;
            Ok(delta)
        }

        #[cfg(target_os = "linux")]
        {
            use crate::error::BoundaryExitStatus;
            use crate::isolation::{
                MountConfig, NamespaceFlags, ProcessBoundaryConfig, SeccompFilter, SyscallAction,
                execute_isolated_process_with_inspection, landlock_supported,
            };
            use std::fs::File;
            use std::io::{Read, Seek, SeekFrom, Write};
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::{AsRawFd, FromRawFd};
            use std::process::Command;

            if !landlock_supported() {
                return Err(IsolationError::LandlockFailure(
                    "Linux execution requires Landlock ABI 3 or newer".to_string(),
                ));
            }
            let mut coordinator = DeltaCoordinator::new();
            coordinator
                .snapshot_baseline(Some(&baseline.0))
                .map_err(IsolationError::DeltaError)?;

            // Mount an empty private tmpfs separately so it never shadows the cloned workspace.
            let ephemeral_tmpfs = OwnedTempDir::new("tmpfs")?;
            let capture_dir = OwnedTempDir::new("capture")?;
            let open_capture = |name: &str| -> Result<File, IsolationError> {
                std::fs::OpenOptions::new()
                    .create_new(true)
                    .read(true)
                    .write(true)
                    .mode(0o600)
                    .open(capture_dir.0.join(name))
                    .map_err(|e| {
                        IsolationError::ProcessFailure(format!("capture file {name}: {e}"))
                    })
            };
            let mut out_file = open_capture("stdout")?;
            let mut err_file = open_capture("stderr")?;
            let mut status_file = open_capture("status")?;
            let out_fd = out_file.as_raw_fd();
            let err_fd = err_file.as_raw_fd();
            let status_fd = status_file.as_raw_fd();

            let scratch_owned = request.scratch_dir.to_path_buf();
            let command_owned = request.command.to_vec();
            let proxy_owned = request.proxy_url.map(str::to_string);

            // Arbitrary CLI commands require standard syscall surface; Landlock + read-only host
            // mounts + isolated namespaces enforce the filesystem and network boundaries.
            let config = ProcessBoundaryConfig {
                namespaces: NamespaceFlags::default(),
                mount_config: MountConfig {
                    tmpfs_path: ephemeral_tmpfs.0.clone(),
                    mount_sterile_proc: true,
                    writable_paths: vec![scratch_owned.clone()],
                },
                seccomp_filter: SeccompFilter::new(SyscallAction::Allow),
                landlock: true,
                ..Default::default()
            };
            let (status, inspected) = execute_isolated_process_with_inspection(
                &config,
                move || {
                    let mut cmd = Command::new(&command_owned[0]);
                    cmd.args(&command_owned[1..])
                        .current_dir(&scratch_owned)
                        .env_clear()
                        .env(
                            "PATH",
                            std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
                        )
                        .env("TMPDIR", &scratch_owned);
                    for key in ["LANG", "LC_ALL"] {
                        if let Some(val) = std::env::var_os(key) {
                            cmd.env(key, val);
                        }
                    }
                    if let Some(proxy) = proxy_owned {
                        for key in [
                            "HTTP_PROXY",
                            "HTTPS_PROXY",
                            "ALL_PROXY",
                            "http_proxy",
                            "https_proxy",
                            "all_proxy",
                        ] {
                            cmd.env(key, &proxy);
                        }
                        cmd.env("NO_PROXY", "");
                    }
                    let (stdout, stderr, code) = match cmd.output() {
                        Ok(o) => (o.stdout, o.stderr, o.status.code().unwrap_or(128)),
                        Err(e) => (
                            Vec::new(),
                            format!("failed to execute command: {e}\n").into_bytes(),
                            127,
                        ),
                    };
                    // SAFETY: descriptors are inherited open from the parent, remain alive until
                    // after `execute_isolated_process_with_inspection` returns, and ManuallyDrop
                    // prevents closing the parent's copies.
                    unsafe {
                        let mut out = std::mem::ManuallyDrop::new(File::from_raw_fd(out_fd));
                        let mut err = std::mem::ManuallyDrop::new(File::from_raw_fd(err_fd));
                        let mut st = std::mem::ManuallyDrop::new(File::from_raw_fd(status_fd));
                        let _ = out.write_all(&stdout).and_then(|()| out.flush());
                        let _ = err.write_all(&stderr).and_then(|()| err.flush());
                        let _ = write!(&mut *st, "{code}").and_then(|()| st.flush());
                    }
                },
                |ctx| {
                    coordinator.compute_full_delta_at(
                        ctx.child_pid,
                        None,
                        Some(request.scratch_dir),
                    )
                },
            )?;
            if !matches!(status, BoundaryExitStatus::Exited(0)) {
                return Err(IsolationError::ProcessFailure(format!(
                    "sandbox terminated abnormally: {status:?}"
                )));
            }
            let mut delta = inspected
                .ok_or_else(|| {
                    IsolationError::ProcessFailure("delta inspection did not run".to_string())
                })?
                .map_err(IsolationError::DeltaError)?;
            let read_all = |f: &mut File| -> Result<Vec<u8>, IsolationError> {
                f.seek(SeekFrom::Start(0))
                    .map_err(|e| IsolationError::ProcessFailure(format!("capture seek: {e}")))?;
                let mut buf = Vec::new();
                f.read_to_end(&mut buf)
                    .map_err(|e| IsolationError::ProcessFailure(format!("capture read: {e}")))?;
                Ok(buf)
            };
            delta.stdout = read_all(&mut out_file)?;
            delta.stderr = read_all(&mut err_file)?;
            let code_bytes = read_all(&mut status_file)?;
            delta.exit_code = String::from_utf8_lossy(&code_bytes)
                .trim()
                .parse()
                .map_err(|_| {
                    IsolationError::ProcessFailure("child did not report exit status".to_string())
                })?;
            Ok(delta)
        }
    }
}
