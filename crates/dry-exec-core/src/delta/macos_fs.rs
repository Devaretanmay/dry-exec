//! macOS APFS Copy-on-Write (clonefile) filesystem snapshotting and diffing engine.

use crate::error::DeltaError;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

unsafe extern "C" {
    pub fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32)
    -> libc::c_int;
}

pub const CLONE_NOFOLLOW: u32 = 0x0001;

pub(super) fn clonefile_path(src: &Path, dst: &Path) -> bool {
    let Ok(c_src) = CString::new(src.as_os_str().as_bytes()) else {
        return false;
    };
    let Ok(c_dst) = CString::new(dst.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_src` and `c_dst` are valid NUL-terminated paths and `CLONE_NOFOLLOW` prevents
    // following a terminal symlink.
    unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), CLONE_NOFOLLOW) == 0 }
}

/// Instantly snapshots a target directory into an ephemeral scratch path via APFS clonefile.
pub fn apfs_clone_directory(src: &Path, dst: &Path) -> Result<(), DeltaError> {
    crate::delta::clone::reject_overlap(src, dst)?;
    if fs::symlink_metadata(src).is_err() {
        fs::create_dir_all(dst)?;
        return Ok(());
    }

    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }

    // Ensure dst does not already exist as clonefile requires non-existing destination.
    crate::delta::clone::remove_existing_dst(dst)?;

    if !clonefile_path(src, dst) {
        crate::delta::clone::remove_existing_dst(dst)?;
        crate::delta::clone::clone_tree(src, dst)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delta::fs::FsSnapshot;
    use crate::delta::types::FsMutation;
    use tempfile::tempdir;

    #[test]
    fn direct_apfs_clone_rejects_source_as_destination() {
        let source = tempdir().unwrap();
        fs::write(source.path().join("keep"), b"keep").unwrap();
        assert!(apfs_clone_directory(source.path(), source.path()).is_err());
        assert_eq!(fs::read(source.path().join("keep")).unwrap(), b"keep");
    }

    #[test]
    fn fallback_clone_preserves_directory_and_dangling_symlinks() {
        let src = tempdir().unwrap();
        let dst = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::write(outside.path().join("private"), b"private").unwrap();
        std::os::unix::fs::symlink(outside.path(), src.path().join("directory_link")).unwrap();
        std::os::unix::fs::symlink("missing", src.path().join("dangling_link")).unwrap();
        crate::delta::clone::clone_tree(src.path(), dst.path()).unwrap();
        for name in ["directory_link", "dangling_link"] {
            assert!(
                fs::symlink_metadata(dst.path().join(name))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(
                fs::read_link(src.path().join(name)).unwrap(),
                fs::read_link(dst.path().join(name)).unwrap()
            );
        }
    }

    #[test]
    fn delta_preserves_symlinks_and_empty_directories_without_following_links() {
        let baseline = tempdir().unwrap();
        let current = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::write(outside.path().join("private.txt"), b"private").unwrap();
        std::os::unix::fs::symlink(outside.path(), current.path().join("link")).unwrap();
        std::os::unix::fs::symlink("missing", current.path().join("broken")).unwrap();
        fs::create_dir(current.path().join("empty")).unwrap();
        let delta = FsSnapshot::capture(baseline.path())
            .unwrap()
            .compute_delta_at(current.path())
            .unwrap();
        let paths: Vec<_> = delta
            .iter()
            .map(|mutation| mutation.path().to_path_buf())
            .collect();
        assert_eq!(
            paths,
            vec!["broken", "empty", "link"]
                .into_iter()
                .map(std::path::PathBuf::from)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn delta_reports_deleted_root_contents() {
        let baseline = tempdir().unwrap();
        let current = tempdir().unwrap();
        fs::write(baseline.path().join("removed"), b"data").unwrap();
        let missing = current.path().join("missing");
        let delta = FsSnapshot::capture(baseline.path())
            .unwrap()
            .compute_delta_at(&missing)
            .unwrap();
        assert!(matches!(&delta[..], [FsMutation::Deleted { .. }]));
    }

    #[test]
    fn test_apfs_clone_and_delta_computation() {
        let src_dir = tempdir().expect("tempdir");
        let dst_dir = tempdir().expect("tempdir");

        let test_file = src_dir.path().join("data.txt");
        fs::write(&test_file, b"initial baseline").expect("write");

        let clone_target = dst_dir.path().join("cloned_sandbox");
        apfs_clone_directory(src_dir.path(), &clone_target).expect("apfs clone");

        assert!(clone_target.join("data.txt").exists());

        // Mutate existing file and create new file in clone
        fs::write(clone_target.join("data.txt"), b"mutated data").expect("write mutation");
        fs::write(clone_target.join("new_file.txt"), b"brand new").expect("write new");

        let deltas = FsSnapshot::capture(src_dir.path())
            .unwrap()
            .compute_delta_at(&clone_target)
            .expect("compute delta");
        assert_eq!(deltas.len(), 2);

        let created_found = deltas
            .iter()
            .any(|d| matches!(d, FsMutation::Created { .. }));
        let modified_found = deltas
            .iter()
            .any(|d| matches!(d, FsMutation::Modified { .. }));
        assert!(created_found);
        assert!(modified_found);
    }
}
