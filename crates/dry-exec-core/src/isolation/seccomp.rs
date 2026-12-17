//! Seccomp-BPF syscall interception filter builder and runtime attachment.

use crate::error::IsolationError;

pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;

#[cfg(target_arch = "x86_64")]
pub const CURRENT_AUDIT_ARCH: u32 = AUDIT_ARCH_X86_64;

#[cfg(target_arch = "aarch64")]
pub const CURRENT_AUDIT_ARCH: u32 = AUDIT_ARCH_AARCH64;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub const CURRENT_AUDIT_ARCH: u32 = 0;

/// Action triggered when a syscall matches or defaults within the BPF filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallAction {
    Allow,
    Trap,
    KillProcess,
    Errno(u16),
}

impl SyscallAction {
    pub fn to_seccomp_ret(self) -> u32 {
        match self {
            Self::Allow => libc::SECCOMP_RET_ALLOW,
            Self::Trap => libc::SECCOMP_RET_TRAP,
            Self::KillProcess => libc::SECCOMP_RET_KILL_PROCESS,
            Self::Errno(e) => libc::SECCOMP_RET_ERRNO | (e as u32 & 0x0000ffff),
        }
    }
}

/// Seccomp-BPF filter generator enforcing deterministic syscall interception boundaries.
#[derive(Debug, Clone)]
pub struct SeccompFilter {
    default_action: SyscallAction,
    allowed_syscalls: Vec<i64>,
    trapped_syscalls: Vec<i64>,
}

impl Default for SeccompFilter {
    fn default() -> Self {
        Self::new(SyscallAction::Trap)
    }
}

impl SeccompFilter {
    /// Construct a new filter with a designated default boundary action.
    pub fn new(default_action: SyscallAction) -> Self {
        Self {
            default_action,
            allowed_syscalls: Vec::new(),
            trapped_syscalls: Vec::new(),
        }
    }

    /// Whitelist a specific syscall number.
    pub fn allow(mut self, syscall_nr: i64) -> Self {
        if !self.allowed_syscalls.contains(&syscall_nr) {
            self.allowed_syscalls.push(syscall_nr);
        }
        self
    }

    /// Trap a specific syscall while allowing the remainder of the runtime surface.
    pub fn trap(mut self, syscall_nr: i64) -> Self {
        if !self.trapped_syscalls.contains(&syscall_nr) {
            self.trapped_syscalls.push(syscall_nr);
        }
        self
    }

    /// Whitelist standard baseline compute and IO syscalls.
    pub fn with_baseline_whitelist(mut self) -> Self {
        let baseline = [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_close,
            libc::SYS_fstat,
            libc::SYS_lseek,
            libc::SYS_mmap,
            libc::SYS_munmap,
            libc::SYS_mprotect,
            libc::SYS_brk,
            libc::SYS_exit,
            libc::SYS_exit_group,
            libc::SYS_rt_sigreturn,
            libc::SYS_sigaltstack,
            libc::SYS_getpid,
            libc::SYS_gettid,
            // Ephemeral filesystem IO primitives for in-boundary state mutation
            libc::SYS_openat,
            libc::SYS_newfstatat,
            libc::SYS_statx,
            libc::SYS_ftruncate,
            libc::SYS_fsync,
            libc::SYS_pread64,
            libc::SYS_pwrite64,
            libc::SYS_readv,
            libc::SYS_writev,
            libc::SYS_getdents64,
            // Memory and runtime support primitives
            libc::SYS_mremap,
            libc::SYS_futex,
            libc::SYS_getrandom,
            libc::SYS_clock_gettime,
            libc::SYS_rt_sigprocmask,
            libc::SYS_sched_yield,
        ];

        for nr in baseline {
            self = self.allow(nr);
        }
        self
    }

    /// Compile the rules into raw classic BPF (cBPF) instructions.
    pub fn try_compile_bpf(&self) -> Result<Vec<libc::sock_filter>, IsolationError> {
        // Load arch (offset 4) and syscall number (offset 0) from `struct seccomp_data`.
        let mut filter: Vec<libc::sock_filter> = vec![
            libc::sock_filter {
                code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
                jt: 0,
                jf: 0,
                k: 4,
            },
            libc::sock_filter {
                code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                jt: 1,
                jf: 0,
                k: CURRENT_AUDIT_ARCH,
            },
            libc::sock_filter {
                code: (libc::BPF_RET | libc::BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_KILL_PROCESS,
            },
            libc::sock_filter {
                code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
                jt: 0,
                jf: 0,
                k: 0,
            },
        ];

        // Reject x32 ABI syscalls (`__X32_SYSCALL_BIT = 0x4000_0000`) on x86_64 so they cannot
        // match `AUDIT_ARCH_X86_64` while sidestepping native syscall number checks.
        #[cfg(target_arch = "x86_64")]
        {
            filter.push(libc::sock_filter {
                code: (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16,
                jt: 0,
                jf: 1,
                k: 0x4000_0000,
            });
            filter.push(libc::sock_filter {
                code: (libc::BPF_RET | libc::BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_KILL_PROCESS,
            });
        }

        for &syscall_nr in &self.trapped_syscalls {
            let nr = u32::try_from(syscall_nr).map_err(|_| {
                IsolationError::SeccompFailure(format!(
                    "Invalid trapped syscall number {syscall_nr}"
                ))
            })?;
            filter.push(libc::sock_filter {
                code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                jt: 0,
                jf: 1,
                k: nr,
            });
            filter.push(libc::sock_filter {
                code: (libc::BPF_RET | libc::BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_TRAP,
            });
        }

        let n_rules = self.allowed_syscalls.len();
        if n_rules > usize::from(u8::MAX) {
            return Err(IsolationError::SeccompFailure(format!(
                "Seccomp allowlist count ({n_rules}) exceeds BPF single-instruction jump ceiling (255)"
            )));
        }
        for (i, &syscall_nr) in self.allowed_syscalls.iter().enumerate() {
            let nr = u32::try_from(syscall_nr).map_err(|_| {
                IsolationError::SeccompFailure(format!(
                    "Invalid allowed syscall number {syscall_nr}"
                ))
            })?;
            let offset = n_rules - i;
            let jump_offset_to_allow = u8::try_from(offset).map_err(|_| {
                IsolationError::SeccompFailure("Seccomp jump offset overflow".to_string())
            })?;
            filter.push(libc::sock_filter {
                code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                jt: jump_offset_to_allow,
                jf: 0,
                k: nr,
            });
        }

        filter.push(libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: self.default_action.to_seccomp_ret(),
        });

        filter.push(libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        });

        Ok(filter)
    }

    /// Attach the compiled filter to the calling thread's kernel boundary.
    pub fn attach(&self) -> Result<(), IsolationError> {
        let bpf_program = self.try_compile_bpf()?;
        let prog_len = u16::try_from(bpf_program.len()).map_err(|_| {
            IsolationError::SeccompFailure("Compiled BPF program exceeds 65535 instructions".into())
        })?;

        // SAFETY: `PR_SET_NO_NEW_PRIVS` enables unprivileged `seccomp` filter installation.
        let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if ret != 0 {
            return Err(IsolationError::SeccompFailure(format!(
                "Failed to set PR_SET_NO_NEW_PRIVS: errno {}",
                std::io::Error::last_os_error()
            )));
        }

        let prog = libc::sock_fprog {
            len: prog_len,
            filter: bpf_program.as_ptr() as *mut libc::sock_filter,
        };

        // SAFETY: `prog` points to `bpf_program` which stays alive and immutable across the syscall.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                0,
                &prog as *const libc::sock_fprog,
            )
        };

        if ret != 0 {
            return Err(IsolationError::SeccompFailure(format!(
                "Failed to load seccomp BPF filter program: errno {}",
                std::io::Error::last_os_error()
            )));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trapped_syscall_skips_trap_when_unmatched() {
        let filter = SeccompFilter::new(SyscallAction::Allow).trap(libc::SYS_socket);
        let program = filter.try_compile_bpf().expect("compile bpf");

        let prefix_len = if cfg!(target_arch = "x86_64") { 6 } else { 4 };
        let trap_jump = &program[prefix_len];
        assert_eq!(
            trap_jump.code,
            (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16
        );
        assert_eq!(trap_jump.k, libc::SYS_socket as u32);
        assert_eq!(trap_jump.jt, 0);
        assert_eq!(trap_jump.jf, 1);
        assert_eq!(program[prefix_len + 1].k, libc::SECCOMP_RET_TRAP);
    }

    #[test]
    fn excessive_allowlist_rules_return_error_instead_of_truncating_jump_offsets() {
        let mut filter = SeccompFilter::new(SyscallAction::Errno(libc::EPERM as u16));
        for nr in 0..=i64::from(u8::MAX) {
            filter = filter.allow(nr);
        }
        assert!(filter.try_compile_bpf().is_err());

        let valid = SeccompFilter::new(SyscallAction::Errno(libc::EPERM as u16))
            .allow(libc::SYS_read)
            .allow(libc::SYS_write);
        let prog = valid.try_compile_bpf().expect("2 allowed syscalls compile");
        let prefix_len = if cfg!(target_arch = "x86_64") { 6 } else { 4 };
        // arch check (3) + load (1) [+ optional x32 guard (2)] + 2 JEQ rules + default RET + ALLOW RET
        assert_eq!(prog.len(), prefix_len + 4);
        assert_eq!(prog[prefix_len].jt, 2);
        assert_eq!(prog[prefix_len + 1].jt, 1);
    }
}
