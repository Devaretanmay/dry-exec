//! Linux namespace isolation primitives.

use crate::error::IsolationError;
use nix::sched::{CloneFlags, unshare};
use std::ops::{BitOr, BitOrAssign};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

/// `struct ifreq` is 40 bytes on 64-bit Linux: a 16-byte interface name plus a 24-byte union.
#[repr(C)]
struct IfReqFlags {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _reserved: [u8; 22],
}

/// Bring the loopback interface of the calling network namespace up.
///
/// An isolated network namespace starts with `lo` down, so a bound loopback listener is
/// unreachable (`ENETUNREACH`) until the interface is enabled. The isolated execution layer
/// performs this wiring so the transparent proxy is reachable from within the boundary.
pub fn bring_loopback_up() -> Result<(), IsolationError> {
    const IFF_UP: libc::c_short = 0x1;

    let raw_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(IsolationError::NamespaceFailure(format!(
            "Failed to open interface control socket: {}",
            std::io::Error::last_os_error()
        )));
    }
    let sock = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut request = IfReqFlags {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: 0,
        _reserved: [0; 22],
    };
    for (slot, byte) in request.ifr_name.iter_mut().zip(b"lo\0") {
        *slot = *byte as libc::c_char;
    }

    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS, &mut request) } < 0 {
        return Err(IsolationError::NamespaceFailure(format!(
            "Failed to read loopback interface flags: {}",
            std::io::Error::last_os_error()
        )));
    }

    if request.ifr_flags & IFF_UP != 0 {
        return Ok(());
    }

    request.ifr_flags |= IFF_UP;
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS, &request) } < 0 {
        return Err(IsolationError::NamespaceFailure(format!(
            "Failed to enable loopback interface: {}",
            std::io::Error::last_os_error()
        )));
    }

    Ok(())
}

/// Linux namespace isolation boundary flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamespaceFlags(u32);

impl NamespaceFlags {
    /// Isolate process IDs; ephemeral child becomes PID 1.
    pub const PID: Self = Self(libc::CLONE_NEWPID as u32);
    /// Isolate network stack; prevents external network communication.
    pub const NET: Self = Self(libc::CLONE_NEWNET as u32);
    /// Isolate mount table; changes to mounts do not propagate to host.
    pub const MOUNT: Self = Self(libc::CLONE_NEWNS as u32);
    /// Isolate System V IPC and POSIX message queues.
    pub const IPC: Self = Self(libc::CLONE_NEWIPC as u32);
    /// Isolate hostname and domain name identifiers.
    pub const UTS: Self = Self(libc::CLONE_NEWUTS as u32);
    /// Isolate user and group identifiers for rootless namespace capabilities.
    pub const USER: Self = Self(libc::CLONE_NEWUSER as u32);

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

impl BitOr for NamespaceFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for NamespaceFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl Default for NamespaceFlags {
    fn default() -> Self {
        Self::PID | Self::NET | Self::MOUNT | Self::IPC | Self::UTS
    }
}

impl NamespaceFlags {
    /// Convert to nix CloneFlags representation.
    pub fn to_clone_flags(self) -> CloneFlags {
        let mut flags = CloneFlags::empty();
        if self.contains(Self::PID) {
            flags |= CloneFlags::CLONE_NEWPID;
        }
        if self.contains(Self::NET) {
            flags |= CloneFlags::CLONE_NEWNET;
        }
        if self.contains(Self::MOUNT) {
            flags |= CloneFlags::CLONE_NEWNS;
        }
        if self.contains(Self::IPC) {
            flags |= CloneFlags::CLONE_NEWIPC;
        }
        if self.contains(Self::UTS) {
            flags |= CloneFlags::CLONE_NEWUTS;
        }
        if self.contains(Self::USER) {
            flags |= CloneFlags::CLONE_NEWUSER;
        }
        flags
    }

    /// Disassociate the calling thread's execution layer namespaces.
    pub fn apply_unshare(self) -> Result<(), IsolationError> {
        let flags = self.to_clone_flags();
        unshare(flags).map_err(|e| {
            IsolationError::NamespaceFailure(format!(
                "Failed to unshare execution layer namespaces with flags {flags:?}: {e}"
            ))
        })
    }
}

/// Probe whether this kernel and security boundary permit creating an unprivileged user namespace.
///
/// The probe forks so the calling process never enters the namespace. The child performs only
/// `unshare(2)` and `_exit(2)`, both async-signal-safe after `fork`.
pub fn user_namespace_supported() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| unsafe {
        let pid = libc::fork();
        if pid < 0 {
            return false;
        }
        if pid == 0 {
            let rc = libc::unshare(libc::CLONE_NEWUSER);
            libc::_exit(if rc == 0 { 0 } else { 1 });
        }
        let mut status = 0;
        if libc::waitpid(pid, &mut status, 0) < 0 {
            return false;
        }
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
    })
}
