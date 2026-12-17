//! Copy-on-Write (CoW) memory mapping and cross-boundary inspection primitives.

use crate::error::DeltaError;
#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
#[cfg(target_os = "linux")]
use std::io::Write;
use std::ptr::NonNull;
use std::sync::OnceLock;

/// Baseline 4 KiB page constant retained for compatibility; runtime allocations query [`system_page_size`].
pub const PAGE_SIZE: usize = 4096;

/// Returns the host OS page size in bytes (`sysconf(_SC_PAGESIZE)`), falling back to [`PAGE_SIZE`].
pub fn system_page_size() -> usize {
    static CACHED: OnceLock<usize> = OnceLock::new();
    *CACHED.get_or_init(|| {
        // SAFETY: `sysconf(_SC_PAGESIZE)` reads a process-invariant integer with no pointer args.
        let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(raw)
            .ok()
            .filter(|&sz| sz >= PAGE_SIZE && sz.is_power_of_two())
            .unwrap_or(PAGE_SIZE)
    })
}

/// Ephemeral anonymous memory region backed by Copy-on-Write kernel mappings.
#[derive(Debug)]
pub struct AnonymousMemoryRegion {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: `AnonymousMemoryRegion` exclusively owns an anonymous private `mmap` allocation
// unmapped only on `Drop` (`&mut self`), so sharing `&AnonymousMemoryRegion` across threads is sound.
unsafe impl Send for AnonymousMemoryRegion {}
// SAFETY: `&AnonymousMemoryRegion` exposes only immutable slice access to owned memory.
unsafe impl Sync for AnonymousMemoryRegion {}

impl AnonymousMemoryRegion {
    /// Allocate an anonymous memory region mapped with `MAP_PRIVATE`.
    pub fn allocate(len: usize) -> Result<Self, DeltaError> {
        if len == 0 {
            return Err(DeltaError::MmapFailure(
                "Allocation length must be greater than zero".into(),
            ));
        }

        let page_size = system_page_size();
        let aligned_len = len
            .checked_add(page_size - 1)
            .map(|sum| sum & !(page_size - 1))
            .ok_or_else(|| {
                DeltaError::MmapFailure("Allocation length overflows address space".into())
            })?;

        // SAFETY: `mmap` with `MAP_PRIVATE | MAP_ANONYMOUS` and `fd = -1` allocates a fresh
        // zero-initialized mapping; return value is checked against `MAP_FAILED`.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                aligned_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };

        if ptr == libc::MAP_FAILED {
            return Err(DeltaError::MmapFailure(format!(
                "mmap MAP_PRIVATE failed: errno {}",
                std::io::Error::last_os_error()
            )));
        }

        // Byte-precise delta tracking requires base page-table granularity: a transparent huge
        // page marks an entire 2MB range soft-dirty for a single byte mutation, which defeats
        // the O(P_dirty) scan bound by forcing reads of untouched pages.
        #[cfg(target_os = "linux")]
        // SAFETY: `[ptr, ptr + aligned_len)` is a valid page-aligned anonymous mapping.
        unsafe {
            let _ = libc::madvise(ptr, aligned_len, libc::MADV_NOHUGEPAGE);
        }

        Ok(Self {
            ptr: NonNull::new(ptr as *mut u8)
                .ok_or_else(|| DeltaError::MmapFailure("mmap returned NULL pointer".into()))?,
            len: aligned_len,
        })
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to `self.len` initialized bytes for `&self`'s lifetime.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `&mut self` grants exclusive access to the `self.len` initialized bytes at `self.ptr`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for AnonymousMemoryRegion {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.len` match the `mmap` allocation owned exclusively by `self`.
        unsafe {
            let _ = libc::munmap(self.ptr.as_ptr() as *mut libc::c_void, self.len);
        }
    }
}

/// Reset kernel page-table soft-dirty bits for target process PID.
#[cfg(target_os = "linux")]
pub fn clear_soft_dirty_bits(pid: i32) -> Result<(), DeltaError> {
    let clear_refs_path = format!("/proc/{pid}/clear_refs");
    let mut file = OpenOptions::new()
        .write(true)
        .open(&clear_refs_path)
        .map_err(DeltaError::IoError)?;

    file.write_all(b"4\n").map_err(DeltaError::IoError)?;
    Ok(())
}

/// Read virtual memory from target process address space into destination buffer.
#[cfg(target_os = "linux")]
pub fn read_process_memory(
    pid: i32,
    remote_addr: usize,
    dest: &mut [u8],
) -> Result<(), DeltaError> {
    let local_iov = libc::iovec {
        iov_base: dest.as_mut_ptr() as *mut libc::c_void,
        iov_len: dest.len(),
    };

    let remote_iov = libc::iovec {
        iov_base: remote_addr as *mut libc::c_void,
        iov_len: dest.len(),
    };

    // SAFETY: `local_iov` points to `dest[..dest.len()]` and `remote_iov` is read safely by kernel
    // `process_vm_readv` across address space boundaries without dereferencing in the caller.
    let res = unsafe {
        libc::process_vm_readv(
            pid,
            &local_iov as *const libc::iovec,
            1,
            &remote_iov as *const libc::iovec,
            1,
            0,
        )
    };

    if res >= 0 && res as usize == dest.len() {
        return Ok(());
    }

    let mem_path = format!("/proc/{pid}/mem");
    let file = OpenOptions::new().read(true).open(&mem_path).map_err(|e| {
        DeltaError::ProcessMemoryError {
            pid,
            reason: format!("Failed to open {mem_path}: {e}"),
        }
    })?;

    use std::os::unix::fs::FileExt;
    file.read_exact_at(dest, remote_addr as u64)
        .map_err(|e| DeltaError::ProcessMemoryError {
            pid,
            reason: format!("Failed to read at offset {remote_addr:#x}: {e}"),
        })?;

    Ok(())
}
