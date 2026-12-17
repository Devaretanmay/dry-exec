//! Ephemeral filesystem inode diffing engine.

use crate::delta::digest::Sha256;
use crate::delta::types::{ByteDelta, FsCaptureInfo, FsMutation};
use crate::error::DeltaError;
use std::collections::HashMap;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

// `libc::mode_t` is `u16` on macOS and `u32` on Linux.
#[allow(clippy::unnecessary_cast)]
const S_IFMT: u32 = libc::S_IFMT as u32;
#[allow(clippy::unnecessary_cast)]
const S_IFDIR: u32 = libc::S_IFDIR as u32;
#[allow(clippy::unnecessary_cast)]
const S_IFLNK: u32 = libc::S_IFLNK as u32;
#[allow(clippy::unnecessary_cast)]
const S_IFREG: u32 = libc::S_IFREG as u32;

/// Default upper bound on bytes captured per version of a modified file (8 MiB).
pub const MAX_DIFF_CAPTURE_BYTES: u64 = 8 * 1024 * 1024;

/// Minimal inode metadata snapshot for efficient delta evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InodeRecord {
    pub ino: u64,
    pub mode: u32,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
}

/// Filesystem snapshot containing inode records indexed by relative path.
#[derive(Debug, Clone)]
pub struct FsSnapshot {
    pub root: PathBuf,
    pub records: HashMap<PathBuf, InodeRecord>,
}

impl FsSnapshot {
    /// Capture baseline inode metadata across the designated root directory.
    pub fn capture(root: &Path) -> Result<Self, DeltaError> {
        let mut records = HashMap::new();
        let captured_root = if root.exists() {
            let resolved = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
            traverse_dir(&resolved, &resolved, &mut records)?;
            resolved
        } else {
            root.to_path_buf()
        };
        Ok(Self {
            root: captured_root,
            records,
        })
    }

    /// Empty baseline for an ephemeral root that starts with no durable contents.
    ///
    /// A fresh tmpfs starts empty even when the host path used as its mountpoint contains files;
    /// snapshotting that host path would report every pre-existing inode as deleted.
    pub fn empty(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            records: HashMap::new(),
        }
    }

    /// Compute delta from a mounted view of the same root, such as `/proc/<pid>/root/...`.
    pub fn compute_delta_at(&self, current_root: &Path) -> Result<Vec<FsMutation>, DeltaError> {
        self.compute_delta_at_with_limit(current_root, MAX_DIFF_CAPTURE_BYTES)
    }

    /// Compute filesystem delta from `current_root`, bounding each captured byte slice to `max_capture_bytes`.
    pub fn compute_delta_at_with_limit(
        &self,
        current_root: &Path,
        max_capture_bytes: u64,
    ) -> Result<Vec<FsMutation>, DeltaError> {
        let mut current_records = HashMap::new();
        if current_root.exists() {
            traverse_dir(current_root, current_root, &mut current_records)?;
        }

        let mut mutations = Vec::new();

        for (rel_path, current) in &current_records {
            match self.records.get(rel_path) {
                None => {
                    mutations.push(FsMutation::Created {
                        path: rel_path.clone(),
                        mode: current.mode,
                        size: current.size,
                    });
                }
                Some(prev) => {
                    let current_kind = current.mode & S_IFMT;
                    let previous_kind = prev.mode & S_IFMT;
                    let previous_path = self.root.join(rel_path);
                    let current_path = current_root.join(rel_path);

                    if current_kind != previous_kind {
                        mutations.push(FsMutation::Created {
                            path: rel_path.clone(),
                            mode: current.mode,
                            size: current.size,
                        });
                        continue;
                    }

                    if current_kind == S_IFDIR {
                        continue;
                    }

                    if current_kind == S_IFLNK {
                        let previous_target =
                            std::fs::read_link(&previous_path).map_err(DeltaError::IoError)?;
                        let current_target =
                            std::fs::read_link(&current_path).map_err(DeltaError::IoError)?;
                        if previous_target != current_target {
                            let cap = usize::try_from(max_capture_bytes).unwrap_or(usize::MAX);
                            let full_orig = previous_target.as_os_str().as_bytes();
                            let full_mut = current_target.as_os_str().as_bytes();
                            let orig = full_orig[..full_orig.len().min(cap)].to_vec();
                            let mut_bytes = full_mut[..full_mut.len().min(cap)].to_vec();
                            let truncated =
                                orig.len() < full_orig.len() || mut_bytes.len() < full_mut.len();
                            let capture = FsCaptureInfo {
                                original_size: full_orig.len() as u64,
                                mutated_size: full_mut.len() as u64,
                                captured_original_bytes: orig.len(),
                                captured_mutated_bytes: mut_bytes.len(),
                                truncated,
                                capture_complete: !truncated,
                                original_sha256: None,
                                mutated_sha256: None,
                            };
                            mutations.push(FsMutation::Modified {
                                path: rel_path.clone(),
                                deltas: vec![ByteDelta {
                                    offset: 0,
                                    original: orig,
                                    mutated: mut_bytes,
                                }],
                                capture,
                            });
                        }
                        continue;
                    }

                    // Only regular files have diffable byte content; avoid opening FIFOs/sockets/devices.
                    if current_kind != S_IFREG {
                        continue;
                    }

                    // Clone-based trials give every cloned inode a fresh mtime, so metadata
                    // comparison would report untouched files as modified. Compare content and
                    // derive the byte payload and completeness metadata from the retained baseline.
                    if let Some((deltas, capture)) =
                        diff_file_bytes(&previous_path, &current_path, max_capture_bytes)?
                    {
                        mutations.push(FsMutation::Modified {
                            path: rel_path.clone(),
                            deltas,
                            capture,
                        });
                    }
                }
            }
        }

        for rel_path in self.records.keys() {
            if !current_records.contains_key(rel_path) {
                mutations.push(FsMutation::Deleted {
                    path: rel_path.clone(),
                });
            }
        }

        mutations.sort_by(|left, right| left.path().cmp(right.path()));
        Ok(mutations)
    }
}

fn open_regular_nofollow(path: &Path) -> Result<Option<(std::fs::File, u64)>, DeltaError> {
    use std::os::unix::fs::OpenOptionsExt;

    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ELOOP) | Some(libc::ENXIO) | Some(libc::ENOENT)
            ) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(DeltaError::IoError(err)),
    };
    let meta = file.metadata().map_err(DeltaError::IoError)?;
    if !meta.file_type().is_file() {
        return Ok(None);
    }
    Ok(Some((file, meta.len())))
}

/// Compare two regular files via a single `O_NOFOLLOW` pass per file, streaming equality, full
/// SHA-256 digests, and bounded prefix capture without re-opening by pathname.
fn diff_file_bytes(
    previous: &Path,
    current: &Path,
    max_capture_bytes: u64,
) -> Result<Option<(Vec<ByteDelta>, FsCaptureInfo)>, DeltaError> {
    let Some((mut prev_file, previous_size)) = open_regular_nofollow(previous)? else {
        return Ok(None);
    };
    let Some((mut curr_file, current_size)) = open_regular_nofollow(current)? else {
        return Ok(None);
    };

    let cap_usize = usize::try_from(max_capture_bytes).unwrap_or(usize::MAX);
    let mut prev_hasher = Sha256::new();
    let mut curr_hasher = Sha256::new();
    let mut original = Vec::with_capacity(cap_usize.min(previous_size as usize));
    let mut mutated = Vec::with_capacity(cap_usize.min(current_size as usize));
    let mut identical = previous_size == current_size;

    let mut prev_buf = [0u8; 64 * 1024];
    let mut curr_buf = [0u8; 64 * 1024];
    let mut prev_eof = false;
    let mut curr_eof = false;

    while !prev_eof || !curr_eof {
        let p_n = if prev_eof {
            0
        } else {
            let n = read_full_chunk(&mut prev_file, &mut prev_buf).map_err(DeltaError::IoError)?;
            if n == 0 {
                prev_eof = true;
            } else {
                prev_hasher.update(&prev_buf[..n]);
                if original.len() < cap_usize {
                    let take = (cap_usize - original.len()).min(n);
                    original.extend_from_slice(&prev_buf[..take]);
                }
            }
            n
        };

        let c_n = if curr_eof {
            0
        } else {
            let n = read_full_chunk(&mut curr_file, &mut curr_buf).map_err(DeltaError::IoError)?;
            if n == 0 {
                curr_eof = true;
            } else {
                curr_hasher.update(&curr_buf[..n]);
                if mutated.len() < cap_usize {
                    let take = (cap_usize - mutated.len()).min(n);
                    mutated.extend_from_slice(&curr_buf[..take]);
                }
            }
            n
        };

        if identical && (p_n != c_n || prev_buf[..p_n] != curr_buf[..c_n]) {
            identical = false;
        }
    }

    if identical {
        return Ok(None);
    }

    let captured_original_bytes = original.len();
    let captured_mutated_bytes = mutated.len();
    let truncated = (captured_original_bytes as u64) < previous_size
        || (captured_mutated_bytes as u64) < current_size;

    let capture = FsCaptureInfo {
        original_size: previous_size,
        mutated_size: current_size,
        captured_original_bytes,
        captured_mutated_bytes,
        truncated,
        capture_complete: !truncated,
        original_sha256: Some(prev_hasher.finalize()),
        mutated_sha256: Some(curr_hasher.finalize()),
    };

    Ok(Some((
        vec![ByteDelta {
            offset: 0,
            original,
            mutated,
        }],
        capture,
    )))
}

/// Read up to `buf.len()` bytes (only returning fewer when EOF is reached) so short reads on
/// matching files never spuriously trigger `p_n != c_n`.
fn read_full_chunk(file: &mut std::fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}

/// Recursively traverses a directory via `symlink_metadata`.
fn traverse_dir(
    base_root: &Path,
    current_dir: &Path,
    records: &mut HashMap<PathBuf, InodeRecord>,
) -> Result<(), DeltaError> {
    let entries = std::fs::read_dir(current_dir).map_err(DeltaError::IoError)?;

    for entry in entries {
        let entry = entry.map_err(DeltaError::IoError)?;
        let path = entry.path();
        let rel_path = path
            .strip_prefix(base_root)
            .map_err(|e| DeltaError::FsDiffError(e.to_string()))?
            .to_path_buf();

        let stat = stat_path(&path)?;
        let is_dir = (stat.mode & S_IFMT) == S_IFDIR;

        records.insert(rel_path, stat);

        if is_dir {
            traverse_dir(base_root, &path, records)?;
        }
    }

    Ok(())
}

/// Retrieve inode metadata via `std::fs::symlink_metadata`.
fn stat_path(path: &Path) -> Result<InodeRecord, DeltaError> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path)?;
    Ok(InodeRecord {
        ino: meta.ino(),
        mode: meta.mode(),
        size: meta.size(),
        mtime_sec: meta.mtime(),
        mtime_nsec: u32::try_from(meta.mtime_nsec()).unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::fs;
    use tempfile::tempdir;

    proptest! {
        #[test]
        fn diff_file_bytes_respects_capture_cap_and_truncation_invariants(
            orig in prop::collection::vec(any::<u8>(), 0..128),
            curr in prop::collection::vec(any::<u8>(), 0..128),
            cap in 0u64..160
        ) {
            let dir = tempdir().unwrap();
            let orig_path = dir.path().join("orig.bin");
            let curr_path = dir.path().join("curr.bin");
            fs::write(&orig_path, &orig).unwrap();
            fs::write(&curr_path, &curr).unwrap();

            let result = diff_file_bytes(&orig_path, &curr_path, cap).unwrap();
            if orig == curr {
                prop_assert!(result.is_none());
            } else {
                let (deltas, capture) = result.expect("changed bytes produce capture");
                prop_assert_eq!(deltas.len(), 1);
                prop_assert_eq!(capture.original_size, orig.len() as u64);
                prop_assert_eq!(capture.mutated_size, curr.len() as u64);
                prop_assert_eq!(capture.captured_original_bytes, orig.len().min(cap as usize));
                prop_assert_eq!(capture.captured_mutated_bytes, curr.len().min(cap as usize));
                let expect_complete = (orig.len() as u64) <= cap && (curr.len() as u64) <= cap;
                prop_assert_eq!(capture.capture_complete, expect_complete);
                prop_assert_eq!(capture.truncated, !expect_complete);
                prop_assert_ne!(capture.original_sha256, capture.mutated_sha256);
            }
        }
    }

    #[test]
    fn content_diff_reports_modified_bytes_and_ignores_identical_mtime_changes() {
        let baseline = tempdir().expect("baseline");
        let current = tempdir().expect("current");

        fs::write(baseline.path().join("changed.txt"), b"before").expect("write baseline");
        fs::write(current.path().join("changed.txt"), b"after!").expect("write current");
        fs::write(baseline.path().join("same.txt"), b"unchanged").expect("write baseline");
        fs::write(current.path().join("same.txt"), b"unchanged").expect("write current");
        fs::write(current.path().join("created.txt"), b"new").expect("write created");

        let snapshot = FsSnapshot::capture(baseline.path()).expect("snapshot");
        let mutations = snapshot
            .compute_delta_at(current.path())
            .expect("compute delta");

        let changed = mutations
            .iter()
            .find(|mutation| mutation.path() == Path::new("changed.txt"))
            .expect("changed file");
        match changed {
            FsMutation::Modified { deltas, .. } => {
                assert_eq!(deltas.len(), 1);
                assert_eq!(deltas[0].original, b"before");
                assert_eq!(deltas[0].mutated, b"after!");
            }
            other => panic!("expected modified, got {other:?}"),
        }

        assert!(
            !mutations
                .iter()
                .any(|mutation| mutation.path() == Path::new("same.txt")),
            "unchanged content must not be reported as modified"
        );
        assert!(mutations.iter().any(|mutation| {
            mutation.path() == Path::new("created.txt")
                && matches!(mutation, FsMutation::Created { .. })
        }));
    }

    #[test]
    fn content_diff_reports_deletions_against_baseline() {
        let baseline = tempdir().expect("baseline");
        let current = tempdir().expect("current");
        fs::write(baseline.path().join("removed.txt"), b"gone").expect("write baseline");

        let snapshot = FsSnapshot::capture(baseline.path()).expect("snapshot");
        let mutations = snapshot
            .compute_delta_at(current.path())
            .expect("compute delta");

        assert!(mutations.iter().any(|mutation| {
            mutation.path() == Path::new("removed.txt")
                && matches!(mutation, FsMutation::Deleted { .. })
        }));
    }

    #[test]
    fn empty_snapshot_reports_child_files_as_created() {
        let current = tempdir().expect("current");
        fs::write(current.path().join("ephemeral.txt"), b"data").expect("write");

        let snapshot = FsSnapshot::empty(Path::new("/nonexistent"));
        let mutations = snapshot
            .compute_delta_at(current.path())
            .expect("compute delta");

        assert!(mutations.iter().any(|mutation| {
            mutation.path() == Path::new("ephemeral.txt")
                && matches!(mutation, FsMutation::Created { size: 4, .. })
        }));
    }
    #[test]
    fn content_diff_reports_type_changes_and_symlink_retargets() {
        let baseline = tempdir().expect("baseline");
        let current = tempdir().expect("current");

        fs::write(baseline.path().join("replaced.txt"), b"file").expect("write baseline");
        std::os::unix::fs::symlink("target", current.path().join("replaced.txt")).expect("link");
        std::os::unix::fs::symlink("old", baseline.path().join("moved_link")).expect("link");
        std::os::unix::fs::symlink("new", current.path().join("moved_link")).expect("link");

        let snapshot = FsSnapshot::capture(baseline.path()).expect("snapshot");
        let mutations = snapshot
            .compute_delta_at(current.path())
            .expect("compute delta");

        assert!(mutations.iter().any(|mutation| {
            mutation.path() == Path::new("replaced.txt")
                && matches!(mutation, FsMutation::Created { .. })
        }));

        let moved = mutations
            .iter()
            .find(|mutation| mutation.path() == Path::new("moved_link"))
            .expect("retargeted symlink");
        match moved {
            FsMutation::Modified { deltas, .. } => {
                assert_eq!(deltas[0].original, b"old");
                assert_eq!(deltas[0].mutated, b"new");
            }
            other => panic!("expected modified, got {other:?}"),
        }
    }

    #[test]
    fn content_diff_skips_named_pipes_without_blocking() {
        let baseline = tempdir().expect("baseline");
        let current = tempdir().expect("current");
        let fifo_a =
            std::ffi::CString::new(baseline.path().join("pipe").to_str().unwrap()).unwrap();
        let fifo_b = std::ffi::CString::new(current.path().join("pipe").to_str().unwrap()).unwrap();
        // SAFETY: Valid C strings for creating temporary test FIFOs inside `tempdir`.
        unsafe {
            assert_eq!(libc::mkfifo(fifo_a.as_ptr(), 0o600), 0);
            assert_eq!(libc::mkfifo(fifo_b.as_ptr(), 0o600), 0);
        }
        let snapshot = FsSnapshot::capture(baseline.path()).expect("snapshot");
        let mutations = snapshot
            .compute_delta_at(current.path())
            .expect("compute delta with FIFO");
        assert!(mutations.is_empty());
    }
}
