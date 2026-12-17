//! macOS isolated child process supervisor with Seatbelt kernel enforcement.

use crate::error::{BoundaryExitStatus, IsolationError};
use crate::isolation::macos_seatbelt::{
    SeatbeltConfig, apply_seatbelt_profile_cstr, generate_seatbelt_profile,
};
use std::ffi::CString;
use std::io::Read;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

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

fn read_pipe_bounded(
    fd: std::os::unix::io::RawFd,
    limit: Option<usize>,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut output = Vec::new();
    let mut truncated = false;
    // SAFETY: Caller transfers exclusive ownership of the open read end `fd` to this thread.
    let mut pipe = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut buf = [0u8; 8192];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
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
    Ok((output, truncated))
}

fn write_all_fd(fd: std::os::unix::io::RawFd, bytes: &[u8]) {
    let mut written = 0;
    while written < bytes.len() {
        // SAFETY: `fd` is an open writable descriptor; pointer stays within `bytes`.
        let n = unsafe {
            libc::write(
                fd,
                bytes[written..].as_ptr().cast::<libc::c_void>(),
                bytes.len() - written,
            )
        };
        if n <= 0 {
            break;
        }
        written += n as usize;
    }
}

/// Wait for `pid` to exit up to `timeout_ms` using macOS `kqueue` (`EVFILT_PROC`), killing its
/// process group on timeout. Returns `Ok(Some(timeout_ms))` on timeout or `Ok(None)` on exit.
fn wait_with_kqueue_timeout(
    pid: libc::pid_t,
    timeout_ms: Option<u64>,
    status: &mut libc::c_int,
) -> Result<Option<u64>, IsolationError> {
    let Some(limit_ms) = timeout_ms.filter(|&ms| ms > 0) else {
        // SAFETY: `pid > 0`, `status` is a valid stack out-pointer.
        let rc = unsafe { libc::waitpid(pid, status, 0) };
        if rc < 0 {
            return Err(IsolationError::ProcessFailure(format!(
                "waitpid() failed: errno {}",
                std::io::Error::last_os_error()
            )));
        }
        return Ok(None);
    };

    // SAFETY: `kqueue()` allocates a kernel event queue descriptor checked for `< 0`.
    let kq = unsafe { libc::kqueue() };
    if kq < 0 {
        return Err(IsolationError::ProcessFailure(format!(
            "kqueue() failed: errno {}",
            std::io::Error::last_os_error()
        )));
    }

    let ident = usize::try_from(pid).map_err(|_| {
        // SAFETY: `kq` is a valid open file descriptor.
        unsafe { libc::close(kq) };
        IsolationError::ProcessFailure(format!("Invalid child pid {pid}"))
    })?;

    let kev = libc::kevent {
        ident,
        filter: libc::EVFILT_PROC,
        flags: libc::EV_ADD | libc::EV_ONESHOT,
        fflags: libc::NOTE_EXIT,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    let mut out_kev = libc::kevent {
        ident: 0,
        filter: 0,
        flags: 0,
        fflags: 0,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    let ts = libc::timespec {
        tv_sec: i64::try_from(limit_ms / 1000).unwrap_or(i64::MAX),
        tv_nsec: i64::try_from((limit_ms % 1000) * 1_000_000).unwrap_or(0),
    };

    // Register & wait for child exit in one syscall. If the child exited before registration,
    // `kevent` sets `EV_ERROR` with `ESRCH` or returns `> 0` immediately.
    // SAFETY: `kq`, `&kev`, `&mut out_kev`, and `&ts` are valid stack arguments.
    let nev = unsafe { libc::kevent(kq, &kev, 1, &mut out_kev, 1, &ts) };
    // SAFETY: `kq` is no longer needed once `kevent` returns.
    unsafe { libc::close(kq) };

    if nev < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            // SAFETY: Terminate child group cleanly if monitoring failed unexpectedly.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
                libc::waitpid(pid, status, 0);
            }
            return Err(IsolationError::ProcessFailure(format!(
                "kevent() failed: errno {err}"
            )));
        }
    } else if nev == 0 {
        // SAFETY: Timeout elapsed; reap the isolated process group before returning.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, status, 0);
        }
        return Ok(Some(limit_ms));
    }

    // SAFETY: Child exited (or `EVFILT_PROC` returned); collect wait status cleanly.
    if unsafe { libc::waitpid(pid, status, 0) } < 0 {
        return Err(IsolationError::ProcessFailure(format!(
            "waitpid() failed: errno {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(None)
}

/// Executes an action within a child process locked down by a macOS Seatbelt profile.
pub fn execute_macos_isolated_process<F>(
    scratch_dir: &Path,
    seatbelt_config: &SeatbeltConfig,
    action: F,
) -> Result<i32, IsolationError>
where
    F: FnOnce() -> i32,
{
    let profile = generate_seatbelt_profile(seatbelt_config);
    let profile_cstr = CString::new(profile)
        .map_err(|e| IsolationError::SeatbeltFailure(format!("Invalid CString profile: {e}")))?;
    let scratch_cstr = if scratch_dir.as_os_str().is_empty() {
        None
    } else {
        Some(
            CString::new(scratch_dir.to_string_lossy().as_bytes()).map_err(|e| {
                IsolationError::ProcessFailure(format!("scratch path contains NUL byte: {e}"))
            })?,
        )
    };
    let (mut setup_reader, setup_writer) = UnixStream::pair()
        .map_err(|error| IsolationError::ProcessFailure(format!("setup channel: {error}")))?;
    let setup_fd = setup_writer.as_raw_fd();

    // SAFETY: `fork()` creates a child process; child applies Seatbelt profile without heap
    // allocations in the setup error path before invoking `action` and calling `_exit`.
    unsafe {
        let pid = libc::fork();
        if pid < 0 {
            return Err(IsolationError::ProcessFailure(format!(
                "fork() failed: errno {}",
                std::io::Error::last_os_error()
            )));
        }

        if pid == 0 {
            if let Err(e) = apply_seatbelt_profile_cstr(&profile_cstr) {
                write_all_fd(setup_fd, e.to_string().as_bytes());
                libc::_exit(126);
            }
            if let Some(ref sc) = scratch_cstr
                && libc::chdir(sc.as_ptr()) != 0
            {
                write_all_fd(setup_fd, b"sandboxed chdir failed\n");
                libc::_exit(126);
            }
            libc::close(setup_fd);

            let status = action();
            libc::_exit(status);
        } else {
            drop(setup_writer);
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
    let profile_cstr = CString::new(profile)
        .map_err(|e| IsolationError::SeatbeltFailure(format!("Invalid CString profile: {e}")))?;
    let (mut setup_reader, setup_writer) = UnixStream::pair()
        .map_err(|error| IsolationError::ProcessFailure(format!("setup channel: {error}")))?;
    let setup_fd = setup_writer.as_raw_fd();
    let argv: Vec<CString> = command
        .iter()
        .map(|part| {
            CString::new(part.as_str()).map_err(|e| {
                IsolationError::ProcessFailure(format!("command contains NUL byte: {e}"))
            })
        })
        .collect::<Result<_, _>>()?;
    let scratch_cstr = CString::new(scratch_dir.to_string_lossy().as_bytes()).map_err(|e| {
        IsolationError::ProcessFailure(format!("scratch path contains NUL byte: {e}"))
    })?;
    let proxy_cstr = proxy_url
        .map(|url| {
            CString::new(url).map_err(|e| {
                IsolationError::ProcessFailure(format!("proxy URL contains NUL byte: {e}"))
            })
        })
        .transpose()?;
    let mut argv_ptrs: Vec<*const libc::c_char> = argv.iter().map(|part| part.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    // SAFETY: Pipe descriptors, `fork`, Seatbelt installation, and `execvp` follow POSIX fd
    // ownership discipline; child writes setup diagnostics to `setup_fd` without allocations on the
    // normal path and terminates via `_exit` on failure.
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
            if libc::setpgid(0, 0) != 0 {
                write_all_fd(setup_fd, b"setpgid failed\n");
                libc::_exit(126);
            }
            libc::close(stdout_pipe_fds[0]);
            libc::close(stderr_pipe_fds[0]);
            if libc::dup2(stdout_pipe_fds[1], libc::STDOUT_FILENO) < 0
                || libc::dup2(stderr_pipe_fds[1], libc::STDERR_FILENO) < 0
            {
                write_all_fd(setup_fd, b"stdio dup2 failed\n");
                libc::_exit(126);
            }
            libc::close(stdout_pipe_fds[1]);
            libc::close(stderr_pipe_fds[1]);
            if apply_seatbelt_profile_cstr(&profile_cstr).is_err() {
                write_all_fd(setup_fd, b"sandbox_init failed in isolated child\n");
                libc::_exit(126);
            }
            if libc::chdir(scratch_cstr.as_ptr()) != 0 {
                write_all_fd(setup_fd, b"sandboxed chdir failed\n");
                libc::_exit(126);
            }
            libc::close(setup_fd);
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
        let timed_out_ms = wait_with_kqueue_timeout(pid, limits.timeout_ms, &mut status)?;

        let (stdout, stdout_truncated) = stdout_reader
            .join()
            .map_err(|_| {
                IsolationError::ProcessFailure("stdout reader thread panicked".to_string())
            })?
            .map_err(|e| IsolationError::ProcessFailure(format!("stdout pipe read: {e}")))?;
        let (stderr, stderr_truncated) = stderr_reader
            .join()
            .map_err(|_| {
                IsolationError::ProcessFailure("stderr reader thread panicked".to_string())
            })?
            .map_err(|e| IsolationError::ProcessFailure(format!("stderr pipe read: {e}")))?;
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
