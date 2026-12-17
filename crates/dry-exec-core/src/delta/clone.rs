//! Copy-on-write workspace cloning used to materialize ephemeral trials.

use crate::error::DeltaError;
use std::path::{Component, Path, PathBuf};

/// Resolve `raw` against real symlinks for existing prefixes while tolerating non-existent tails.
pub(crate) fn resolve_path_with_missing_tail(raw: &Path) -> std::io::Result<PathBuf> {
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir()?.join(raw)
    };

    let mut cur = PathBuf::new();
    let mut still_existing = true;
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(std::path::MAIN_SEPARATOR_STR),
            Component::CurDir => {}
            Component::ParentDir => {
                if still_existing {
                    if let Ok(resolved) = std::fs::canonicalize(&cur) {
                        cur = resolved;
                    } else {
                        still_existing = false;
                    }
                }
                cur.pop();
            }
            Component::Normal(seg) => {
                cur.push(seg);
                if still_existing && std::fs::symlink_metadata(&cur).is_err() {
                    still_existing = false;
                }
            }
        }
    }

    if let Ok(resolved) = std::fs::canonicalize(&cur) {
        return Ok(resolved);
    }

    let mut pending = Vec::new();
    let mut probe = cur;
    while !probe.exists() {
        let Some(name) = probe.file_name().map(|n| n.to_os_string()) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("path {raw:?} has no existing ancestor"),
            ));
        };
        pending.push(name);
        if !probe.pop() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("path {raw:?} has no existing ancestor"),
            ));
        }
    }

    let mut canonical = std::fs::canonicalize(&probe)?;
    for seg in pending.into_iter().rev() {
        canonical.push(seg);
    }
    Ok(canonical)
}

/// Reject destinations that overlap the source tree. Removing or cloning into an ancestor or
/// descendant would otherwise delete the source before the clone starts.
pub(super) fn reject_overlap(src: &Path, dst: &Path) -> Result<(), DeltaError> {
    if std::fs::symlink_metadata(src).is_err() {
        return Ok(());
    }
    let src_canonical = std::fs::canonicalize(src).map_err(DeltaError::IoError)?;
    let dst_canonical = resolve_path_with_missing_tail(dst)
        .map_err(|e| DeltaError::ClonefileError(e.to_string()))?;
    if dst_canonical.starts_with(&src_canonical) || src_canonical.starts_with(&dst_canonical) {
        return Err(DeltaError::ClonefileError(
            "clone destination overlaps the source tree".to_string(),
        ));
    }
    Ok(())
}

/// Remove an existing destination path regardless of inode type (dir, file, or symlink).
pub(super) fn remove_existing_dst(dst: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(dst) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => std::fs::remove_dir_all(dst),
        Ok(_) => std::fs::remove_file(dst),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Clone a directory tree without materializing a full byte copy where the filesystem supports
/// reflinks. The destination must not be an ancestor or descendant of the source.
#[cfg(target_os = "macos")]
pub fn clone_directory(src: &Path, dst: &Path) -> Result<(), DeltaError> {
    crate::delta::macos_fs::apfs_clone_directory(src, dst)
}

#[cfg(target_os = "linux")]
fn clone_file_fast(src: &Path, dst: &Path, mode: u32) -> std::io::Result<()> {
    use std::fs::{self, File};
    use std::io;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;

    const FICLONE: libc::c_ulong = 0x4004_9409;
    let mut source = File::open(src)?;
    let mut target = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode & 0o7777)
        .open(dst)?;
    // SAFETY: `FICLONE` operates on two open file descriptors; failure falls back cleanly to `io::copy`.
    let reflinked = unsafe { libc::ioctl(target.as_raw_fd(), FICLONE, source.as_raw_fd()) } == 0;
    if !reflinked {
        io::copy(&mut source, &mut target)?;
    }
    fs::set_permissions(dst, fs::Permissions::from_mode(mode & 0o7777))?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn clone_file_fast(src: &Path, dst: &Path, _mode: u32) -> std::io::Result<()> {
    if !crate::delta::macos_fs::clonefile_path(src, dst) {
        std::fs::copy(src, dst)?;
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn clone_tree(src: &Path, dst: &Path) -> Result<(), DeltaError> {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let metadata = fs::symlink_metadata(src)?;
    let file_type = metadata.file_type();

    if file_type.is_symlink() {
        std::os::unix::fs::symlink(fs::read_link(src)?, dst)?;
    } else if file_type.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            clone_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
        fs::set_permissions(dst, fs::Permissions::from_mode(metadata.mode() & 0o7777))?;
    } else if file_type.is_file() {
        clone_file_fast(src, dst, metadata.mode())?;
    } else {
        return Err(DeltaError::ClonefileError(format!(
            "Unsupported workspace inode: {}",
            src.display()
        )));
    }

    Ok(())
}

/// Clone each entry recursively on Linux using `FICLONE` reflinks for regular files and
/// falling back to a full copy when the underlying filesystem lacks reflink support.
#[cfg(target_os = "linux")]
pub fn clone_directory(src: &Path, dst: &Path) -> Result<(), DeltaError> {
    use std::fs;

    if fs::symlink_metadata(src).is_err() {
        std::fs::create_dir_all(dst).map_err(DeltaError::IoError)?;
        return Ok(());
    }
    reject_overlap(src, dst)?;

    remove_existing_dst(dst).map_err(DeltaError::IoError)?;
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(DeltaError::IoError)?;
    }

    clone_tree(src, dst)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn overlap_check_resolves_missing_relative_parents() {
        let source = tempfile::tempdir_in(".").unwrap();
        let relative_source = source
            .path()
            .strip_prefix(std::env::current_dir().unwrap())
            .unwrap();
        let destination = relative_source.join("not_created/nested");
        assert!(reject_overlap(source.path(), &destination).is_err());
        assert!(source.path().exists());
    }

    #[test]
    fn clone_directory_preserves_tree_without_mutating_source() {
        let source = tempdir().expect("source");
        let target = tempdir().expect("target");
        let clone = target.path().join("workspace");

        fs::create_dir(source.path().join("nested")).expect("mkdir");
        fs::write(source.path().join("nested/file.txt"), b"baseline").expect("write");
        #[cfg(unix)]
        std::os::unix::fs::symlink("nested/file.txt", source.path().join("link")).expect("link");

        clone_directory(source.path(), &clone).expect("clone directory");

        assert_eq!(
            fs::read(clone.join("nested/file.txt")).expect("read clone"),
            b"baseline"
        );
        fs::write(clone.join("nested/file.txt"), b"mutated").expect("mutate clone");
        assert_eq!(
            fs::read(source.path().join("nested/file.txt")).expect("read source"),
            b"baseline"
        );
        assert!(
            fs::symlink_metadata(clone.join("link"))
                .expect("link metadata")
                .file_type()
                .is_symlink()
        );
    }
    #[test]
    fn clone_directory_rejects_overlapping_destination() {
        let source = tempdir().expect("source");
        fs::create_dir(source.path().join("nested")).expect("mkdir");
        fs::write(source.path().join("nested/keep.txt"), b"keep").expect("write");

        let result = clone_directory(source.path(), &source.path().join("nested"));
        assert!(result.is_err());
        assert_eq!(
            fs::read(source.path().join("nested/keep.txt")).expect("read"),
            b"keep"
        );
    }

    #[test]
    fn clone_directory_handles_read_only_trees() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let source = tempdir().expect("source");
        let target = tempdir().expect("target");
        let clone = target.path().join("workspace");

        let ro_dir = source.path().join("readonly_dir");
        fs::create_dir(&ro_dir).expect("mkdir");
        let ro_file = ro_dir.join("readonly_file.txt");
        fs::write(&ro_file, b"readonly content").expect("write");
        #[cfg(unix)]
        {
            fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444)).expect("chmod file");
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).expect("chmod dir");
        }

        clone_directory(source.path(), &clone).expect("clone directory");
        assert_eq!(
            fs::read(clone.join("readonly_dir/readonly_file.txt")).expect("read clone"),
            b"readonly content"
        );

        // Restore permissions so tempdir cleanup succeeds
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755));
            let _ = fs::set_permissions(
                clone.join("readonly_dir"),
                fs::Permissions::from_mode(0o755),
            );
        }
    }
}
