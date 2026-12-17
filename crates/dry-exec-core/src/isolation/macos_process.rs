//! macOS isolated child process supervisor with Seatbelt kernel enforcement.

use crate::error::{BoundaryExitStatus, IsolationError};
use crate::isolation::macos_seatbelt::{
    SeatbeltConfig, apply_seatbelt_profile, generate_seatbelt_profile,
};
use std::io::{Read, Write};
use std::os::unix::io::FromRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

/// Resource limits and execution bounds for macOS Seatbelt commands.
#[derive(Debug, Clone, Default)]
pub struct MacosCommandLimits {
    pub timeout_ms: Option<u64>,
    pub max_stdout_bytes: Option<usize>,
    pub max_stderr_bytes: Option<usize>,
    pub enforced_memory_limit_bytes: Option<u64>,
    pub max_processes: Option<u64>,
}

/// Captured outcome from executing an argv command under macOS Seatbelt.
#[derive(Debug, Clone)]
pub struct MacosCommandOutcome {
    pub status: BoundaryExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

fn read_pipe_bounded(fd: std::os::unix::io::RawFd, limit: Option<usize>) -> (Vec<u8>, bool) {
    let mut output = Vec::new();
    let mut truncated = false;
    let mut pipe = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut buf = [0u8; 8192];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => match limit {
                Some(cap) => {
                    if output.len() < cap {
                        let take = (cap - output.len()).min(n);
                        output.extend_from_slice(&buf[..take]);
                        if take < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                None => output.extend_from_slice(&buf[..n]),
            },
        }
    }
    (output, truncated)
}

/// Executes an action within a child process locked down by a macOS Seatbelt profile.
pub fn execute_macos_isolated_process<F>(
    _scratch_dir: &Path,
    seatbelt_config: &SeatbeltConfig,
    action: F,
) -> Result<i32, IsolationError>
where
    F: FnOnce() -> i32,
{
    let profile = generate_seatbelt_profile(seatbelt_config);
    let (mut setup_reader, mut setup_writer) = UnixStream::pair()
        .map_err(|error| IsolationError::ProcessFailure(format!("setup channel: {error}")))?;

    unsafe {
        let pid = libc::fork();
        if pid < 0 {
            return Err(IsolationError::ProcessFailure(format!(
                "fork() failed: errno {}",
                std::io::Error::last_os_error()
            )));
        }

        if pid == 0 {
            // Child: lock down process with irreversible Seatbelt profile
            if let Err(e) = apply_seatbelt_profile(&profile) {
                let _ = setup_writer.write_all(e.to_string().as_bytes());
                libc::_exit(126);
            }
            drop(setup_writer);

            // Execute isolated action within kernel boundary
            let status = action();
            libc::_exit(status);
        } else {
            drop(setup_writer);
            // Parent supervisor: await child termination
            let mut status = 0;
            let res = libc::waitpid(pid, &mut status, 0);
            if res < 0 {
                return Err(IsolationError::ProcessFailure(format!(
                    "waitpid() failed: errno {}",
                    std::io::Error::last_os_error()
                )));
            }
            let mut setup_error = String::new();
            setup_reader
                .read_to_string(&mut setup_error)
                .map_err(|error| {
                    IsolationError::ProcessFailure(format!("setup channel read: {error}"))
                })?;
            if !setup_error.is_empty() {
                return Err(IsolationError::ProcessFailure(setup_error));
            }

            if libc::WIFEXITED(status) {
                Ok(libc::WEXITSTATUS(status))
            } else if libc::WIFSIGNALED(status) {
                Ok(128 + libc::WTERMSIG(status))
            } else {
                Ok(1)
            }
        }
    }
}

/// Execute a real argv vector directly after Seatbelt installation.
pub fn execute_macos_command(
    scratch_dir: &Path,
    seatbelt_config: &SeatbeltConfig,
    command: &[String],
    proxy_url: Option<&str>,
) -> Result<(i32, Vec<u8>, Vec<u8>), IsolationError> {
    let outcome = execute_macos_command_with_limits(
        scratch_dir,
        seatbelt_config,
        command,
        proxy_url,
        &MacosCommandLimits::default(),
    )?;
    let code = match outcome.status {
        BoundaryExitStatus::Exited(c) => c,
        BoundaryExitStatus::Signaled(sig) => 128 + sig,
        BoundaryExitStatus::SyscallViolation { .. } => 128 + libc::SIGSYS,
        BoundaryExitStatus::TimedOut { .. } => 124,
    };
    Ok((code, outcome.stdout, outcome.stderr))
}

/// Execute an argv vector under macOS Seatbelt with timeout and bounded stdio capture.
pub fn execute_macos_command_with_limits(
    scratch_dir: &Path,
    seatbelt_config: &SeatbeltConfig,
    command: &[String],
    proxy_url: Option<&str>,
    limits: &MacosCommandLimits,
) -> Result<MacosCommandOutcome, IsolationError> {
    if command.is_empty() {
        return Err(IsolationError::ProcessFailure(
            "empty command vector".to_string(),
        ));
    }
    if limits.enforced_memory_limit_bytes.is_some_and(|v| v > 0) {
        return Err(IsolationError::SeatbeltFailure(
            "Enforced process memory ceiling (enforced_memory_limit_bytes) is unsupported on macOS Seatbelt; unset it or run on Linux with cgroup v2".to_string(),
        ));
    }
    if limits.max_processes.is_some_and(|v| v > 0) {
        return Err(IsolationError::SeatbeltFailure(
            "Per-trial max_processes limit is unsupported on macOS Seatbelt without UID interference; run on Linux with cgroup v2 pids controller".to_string(),
        ));
    }
    let profile = generate_seatbelt_profile(seatbelt_config);
    let (mut setup_reader, mut setup_writer) = UnixStream::pair()
        .map_err(|error| IsolationError::ProcessFailure(format!("setup channel: {error}")))?;
    let argv: Vec<std::ffi::CString> = command
        .iter()
        .map(|part| {
            std::ffi::CString::new(part.as_str()).map_err(|e| {
                IsolationError::ProcessFailure(format!("command contains NUL byte: {e}"))
            })
        })
        .collect::<Result<_, _>>()?;
    let scratch_cstr =
        std::ffi::CString::new(scratch_dir.to_string_lossy().as_bytes()).map_err(|e| {
            IsolationError::ProcessFailure(format!("scratch path contains NUL byte: {e}"))
        })?;
    let proxy_cstr = proxy_url
        .map(|url| {
            std::ffi::CString::new(url).map_err(|e| {
                IsolationError::ProcessFailure(format!("proxy URL contains NUL byte: {e}"))
            })
        })
        .transpose()?;
    let mut argv_ptrs: Vec<*const libc::c_char> = argv.iter().map(|part| part.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    unsafe {
        let mut stdout_pipe_fds = [0; 2];
        if libc::pipe(stdout_pipe_fds.as_mut_ptr()) != 0 {
            return Err(IsolationError::ProcessFailure(format!(
                "pipe() failed for stdout: errno {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut stderr_pipe_fds = [0; 2];
        if libc::pipe(stderr_pipe_fds.as_mut_ptr()) != 0 {
            libc::close(stdout_pipe_fds[0]);
            libc::close(stdout_pipe_fds[1]);
            return Err(IsolationError::ProcessFailure(format!(
                "pipe() failed for stderr: errno {}",
                std::io::Error::last_os_error()
            )));
        }

        let pid = libc::fork();
        if pid < 0 {
            libc::close(stdout_pipe_fds[0]);
            libc::close(stdout_pipe_fds[1]);
            libc::close(stderr_pipe_fds[0]);
            libc::close(stderr_pipe_fds[1]);
            return Err(IsolationError::ProcessFailure(format!(
                "fork() failed: errno {}",
                std::io::Error::last_os_error()
            )));
        }
        if pid == 0 {
            // Isolate into its own process group so timeout termination reaps every descendant.
            let _ = libc::setpgid(0, 0);
            libc::close(stdout_pipe_fds[0]);
            libc::close(stderr_pipe_fds[0]);
            if libc::dup2(stdout_pipe_fds[1], libc::STDOUT_FILENO) < 0
                || libc::dup2(stderr_pipe_fds[1], libc::STDERR_FILENO) < 0
            {
                libc::_exit(126);
            }
            libc::close(stdout_pipe_fds[1]);
            libc::close(stderr_pipe_fds[1]);
            if let Err(error) = apply_seatbelt_profile(&profile) {
                let _ = setup_writer.write_all(error.to_string().as_bytes());
                libc::_exit(126);
            }
            if libc::chdir(scratch_cstr.as_ptr()) != 0 {
                let _ = setup_writer.write_all(b"sandboxed chdir failed\n");
                libc::_exit(126);
            }
            drop(setup_writer);
            if let Some(proxy) = &proxy_cstr {
                for key in [
                    c"HTTP_PROXY",
                    c"HTTPS_PROXY",
                    c"ALL_PROXY",
                    c"http_proxy",
                    c"https_proxy",
                    c"all_proxy",
                ] {
                    libc::setenv(key.as_ptr(), proxy.as_ptr(), 1);
                }
                libc::setenv(c"NO_PROXY".as_ptr(), c"".as_ptr(), 1);
            }
            libc::execvp(argv[0].as_ptr(), argv_ptrs.as_ptr());
            libc::perror(c"execvp failed".as_ptr());
            libc::_exit(127);
        }

        drop(setup_writer);
        libc::close(stdout_pipe_fds[1]);
        libc::close(stderr_pipe_fds[1]);
        let max_out = limits.max_stdout_bytes;
        let max_err = limits.max_stderr_bytes;
        let stdout_reader =
            std::thread::spawn(move || read_pipe_bounded(stdout_pipe_fds[0], max_out));
        let stderr_reader =
            std::thread::spawn(move || read_pipe_bounded(stderr_pipe_fds[0], max_err));

        let mut status = 0;
        let mut timed_out_ms = None;
        if let Some(limit_ms) = limits.timeout_ms.filter(|&ms| ms > 0) {
            let deadline = Instant::now() + Duration::from_millis(limit_ms);
            loop {
                let waited = libc::waitpid(pid, &mut status, libc::WNOHANG);
                if waited < 0 {
                    let _ = libc::kill(-pid, libc::SIGKILL);
                    return Err(IsolationError::ProcessFailure(format!(
                        "waitpid() failed: errno {}",
                        std::io::Error::last_os_error()
                    )));
                }
                if waited == pid {
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = libc::kill(-pid, libc::SIGKILL);
                    let _ = libc::kill(pid, libc::SIGKILL);
                    let _ = libc::waitpid(pid, &mut status, 0);
                    timed_out_ms = Some(limit_ms);
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        } else if libc::waitpid(pid, &mut status, 0) < 0 {
            return Err(IsolationError::ProcessFailure(format!(
                "waitpid() failed: errno {}",
                std::io::Error::last_os_error()
            )));
        }

        let (stdout, stdout_truncated) = stdout_reader.join().unwrap_or_default();
        let (stderr, stderr_truncated) = stderr_reader.join().unwrap_or_default();
        let mut setup_error = String::new();
        setup_reader
            .read_to_string(&mut setup_error)
            .map_err(|error| {
                IsolationError::ProcessFailure(format!("setup channel read: {error}"))
            })?;
        if !setup_error.is_empty() {
            return Err(IsolationError::ProcessFailure(setup_error));
        }

        let exit_status = if let Some(ms) = timed_out_ms {
            BoundaryExitStatus::TimedOut { timeout_ms: ms }
        } else if libc::WIFEXITED(status) {
            BoundaryExitStatus::Exited(libc::WEXITSTATUS(status))
        } else if libc::WIFSIGNALED(status) {
            BoundaryExitStatus::Signaled(libc::WTERMSIG(status))
        } else {
            BoundaryExitStatus::Exited(1)
        };

        Ok(MacosCommandOutcome {
            status: exit_status,
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
        })
    }
}
