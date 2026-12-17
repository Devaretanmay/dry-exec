//! Kernel page-table tracking parser utilizing `/proc/[pid]/pagemap` and soft-dirty flags.

use crate::delta::memory::{read_process_memory, system_page_size};
use crate::delta::types::{ByteDelta, PageMutation};
use crate::error::DeltaError;
use std::fs::File;
use std::os::unix::fs::FileExt;

const PAGEMAP_ENTRY_SIZE: usize = 8;
const PAGE_PRESENT_BIT: u64 = 1 << 63;
const PAGE_SWAPPED_BIT: u64 = 1 << 62;
const PAGE_SOFT_DIRTY_BIT: u64 = 1 << 55;
const PAGE_EXCLUSIVE_BIT: u64 = 1 << 56;

/// Probe once in a forked child whether this kernel exposes soft-dirty tracking on private
/// anonymous mappings without clearing PTE soft-dirty bits in the parent process.
fn kernel_soft_dirty_supported() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        let page_size = system_page_size();
        // SAFETY: `fork()` + async-signal-safe syscalls inside the child inspect `/proc/self/pagemap`
        // and `_exit` immediately so parent soft-dirty state is untouched.
        unsafe {
            let pid = libc::fork();
            if pid < 0 {
                return false;
            }
            if pid == 0 {
                let ptr = libc::mmap(
                    std::ptr::null_mut(),
                    page_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
                if ptr == libc::MAP_FAILED {
                    libc::_exit(1);
                }
                std::ptr::write_volatile(ptr.cast::<u8>(), 1);
                let clear_fd = libc::open(c"/proc/self/clear_refs".as_ptr(), libc::O_WRONLY);
                if clear_fd < 0 {
                    libc::_exit(1);
                }
                let wr = libc::write(clear_fd, b"4\n".as_ptr().cast(), 2);
                libc::close(clear_fd);
                if wr != 2 {
                    libc::_exit(1);
                }
                std::ptr::write_volatile(ptr.cast::<u8>(), 2);
                let pm_fd = libc::open(c"/proc/self/pagemap".as_ptr(), libc::O_RDONLY);
                if pm_fd < 0 {
                    libc::_exit(1);
                }
                let offset = ((ptr as usize / page_size) * PAGEMAP_ENTRY_SIZE) as libc::off_t;
                let mut raw = [0u8; PAGEMAP_ENTRY_SIZE];
                let rd = libc::pread(pm_fd, raw.as_mut_ptr().cast(), PAGEMAP_ENTRY_SIZE, offset);
                libc::close(pm_fd);
                if rd != PAGEMAP_ENTRY_SIZE as isize {
                    libc::_exit(1);
                }
                let dirty = (u64::from_le_bytes(raw) & PAGE_SOFT_DIRTY_BIT) != 0;
                libc::_exit(if dirty { 0 } else { 1 });
            }
            let mut status = 0;
            loop {
                if libc::waitpid(pid, &mut status, 0) >= 0 {
                    break libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
                }
                if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                    libc::kill(pid, libc::SIGKILL);
                    let _ = libc::waitpid(pid, &mut status, 0);
                    break false;
                }
            }
        }
    })
}

/// Inspects `/proc/[pid]/pagemap` to compute deterministic memory mutations for `region_len` bytes
/// starting at `base_addr` in process `pid`.
pub fn scan_dirty_pages(
    pid: i32,
    base_addr: usize,
    region_len: usize,
    parent_baseline: &[u8],
) -> Result<Vec<PageMutation>, DeltaError> {
    if parent_baseline.len() < region_len {
        return Err(DeltaError::PagemapParseError(format!(
            "Baseline length ({}) is smaller than inspected region ({region_len})",
            parent_baseline.len()
        )));
    }

    let page_size = system_page_size();
    let num_pages = region_len.div_ceil(page_size);
    let pagemap_path = format!("/proc/{pid}/pagemap");
    let pagemap_file = File::open(&pagemap_path).map_err(|e| {
        DeltaError::PagemapParseError(format!("Failed to open {pagemap_path}: {e}"))
    })?;

    let start_page_index = base_addr / page_size;
    let pagemap_offset = u64::try_from(
        start_page_index
            .checked_mul(PAGEMAP_ENTRY_SIZE)
            .ok_or_else(|| DeltaError::PagemapParseError("pagemap offset overflow".into()))?,
    )
    .map_err(|_| DeltaError::PagemapParseError("pagemap offset exceeds u64".into()))?;

    let total_bytes = num_pages
        .checked_mul(PAGEMAP_ENTRY_SIZE)
        .ok_or_else(|| DeltaError::PagemapParseError("pagemap descriptor size overflow".into()))?;
    let mut descriptors = vec![0u8; total_bytes];
    pagemap_file
        .read_exact_at(&mut descriptors, pagemap_offset)
        .map_err(|e| {
            DeltaError::PagemapParseError(format!("Failed to read pagemap descriptors: {e}"))
        })?;

    let (chunks, _) = descriptors.as_chunks::<PAGEMAP_ENTRY_SIZE>();
    let soft_dirty_available = kernel_soft_dirty_supported()
        || chunks
            .iter()
            .any(|&arr| (u64::from_le_bytes(arr) & PAGE_SOFT_DIRTY_BIT) != 0);

    let mut mutations = Vec::new();
    let mut child_page_buf = vec![0u8; page_size];

    for (page_idx, &arr) in chunks.iter().enumerate() {
        let entry = u64::from_le_bytes(arr);
        let is_present_or_swapped =
            (entry & PAGE_PRESENT_BIT) != 0 || (entry & PAGE_SWAPPED_BIT) != 0;
        let is_soft_dirty = (entry & PAGE_SOFT_DIRTY_BIT) != 0;
        // Some hardened kernels expose the exclusive/COW bit while masking soft-dirty. In a
        // forked boundary, a private page becomes exclusive when the child writes it.
        let is_exclusive = (entry & PAGE_EXCLUSIVE_BIT) != 0;
        let candidate = is_soft_dirty || (!soft_dirty_available && is_exclusive);

        if is_present_or_swapped && candidate {
            let region_offset = page_idx * page_size;
            let page_addr = base_addr.checked_add(region_offset).ok_or_else(|| {
                DeltaError::PagemapParseError("target page address overflow".into())
            })?;
            let page_len = std::cmp::min(page_size, region_len.saturating_sub(region_offset));

            read_process_memory(pid, page_addr, &mut child_page_buf[..page_len])?;
            let page_deltas = compute_slice_deltas(
                region_offset,
                &parent_baseline[region_offset..region_offset + page_len],
                &child_page_buf[..page_len],
            );

            if !page_deltas.is_empty() {
                mutations.push(PageMutation {
                    page_index: page_idx,
                    page_address: page_addr,
                    deltas: page_deltas,
                });
            }
        }
    }

    Ok(mutations)
}

/// Compute contiguous byte differences between equal-length baseline and mutated slices.
pub fn compute_slice_deltas(
    page_region_offset: usize,
    baseline: &[u8],
    mutated: &[u8],
) -> Vec<ByteDelta> {
    let common_len = baseline.len().min(mutated.len());
    let base = &baseline[..common_len];
    let curr = &mutated[..common_len];
    if base == curr {
        return Vec::new();
    }

    let mut deltas = Vec::new();
    let mut in_diff = false;
    let mut diff_start = 0;

    for i in 0..common_len {
        if base[i] != curr[i] {
            if !in_diff {
                in_diff = true;
                diff_start = i;
            }
        } else if in_diff {
            in_diff = false;
            deltas.push(ByteDelta {
                offset: page_region_offset + diff_start,
                original: base[diff_start..i].to_vec(),
                mutated: curr[diff_start..i].to_vec(),
            });
        }
    }

    if in_diff {
        deltas.push(ByteDelta {
            offset: page_region_offset + diff_start,
            original: base[diff_start..common_len].to_vec(),
            mutated: curr[diff_start..common_len].to_vec(),
        });
    }

    deltas
}
