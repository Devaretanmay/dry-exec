//! Journaled workspace commit engine with stale-workspace conflict detection and crash recovery.

use crate::delta::digest::{Sha256, hex_encode, sha256_file};
use crate::delta::{FsMutation, FsSnapshot};
use crate::trial::lifecycle::TrialError;
use crate::trial::recovery::{
    JournalEntry, JournalStatus, TransactionJournal, find_active_journals, fsync_dir,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

/// Deterministic stages where commit tests can inject faults without relying on OS permission hacks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitFaultStage {
    BeforeJournal,
    AfterMutation { index: usize },
    BeforeCommitFinalize,
    BeforeRestore,
}

/// Optional callback invoked during commit/recovery to test fault-tolerance paths.
pub type CommitHook = Box<dyn Fn(&CommitFaultStage) -> Result<(), String> + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingOp {
    Apply,
    Delete,
}

static WORKSPACE_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>> = OnceLock::new();

fn workspace_process_mutex(canonical_ws: &Path) -> Arc<Mutex<()>> {
    let map = WORKSPACE_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = guard.get(canonical_ws).and_then(Weak::upgrade) {
        return existing;
    }
    let created = Arc::new(Mutex::new(()));
    guard.insert(canonical_ws.to_path_buf(), Arc::downgrade(&created));
    created
}

struct WorkspaceFlockGuard {
    _file: fs::File,
}

impl WorkspaceFlockGuard {
    fn acquire(canonical_ws: &Path) -> Result<Self, TrialError> {
        let mut hasher = Sha256::new();
        hasher.update(canonical_ws.to_string_lossy().as_bytes());
        let lock_name = format!("dryexec_ws_{}.lock", hex_encode(&hasher.finalize()[..12]));
        let lock_path = std::env::temp_dir().join(lock_name);
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)
            .map_err(|e| TrialError::CommitFailed {
                reason: format!("Failed to open workspace lock {}: {e}", lock_path.display()),
                recovery_needed: false,
                journal_path: None,
            })?;
        let meta = file.metadata().map_err(|e| TrialError::CommitFailed {
            reason: format!(
                "Failed to inspect workspace lock {}: {e}",
                lock_path.display()
            ),
            recovery_needed: false,
            journal_path: None,
        })?;
        // SAFETY: `geteuid()` reads the calling process effective UID without side effects.
        let euid = unsafe { libc::geteuid() };
        if !meta.is_file() || meta.uid() != euid {
            return Err(TrialError::CommitFailed {
                reason: format!(
                    "Workspace lock {} is not a regular file owned by current user",
                    lock_path.display()
                ),
                recovery_needed: false,
                journal_path: None,
            });
        }
        // SAFETY: `file` owns an open regular file descriptor valid for the duration of this call.
        let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if ret != 0 {
            return Err(TrialError::CommitFailed {
                reason: format!(
                    "Failed to lock workspace {}: {}",
                    canonical_ws.display(),
                    std::io::Error::last_os_error()
                ),
                recovery_needed: false,
                journal_path: None,
            });
        }
        Ok(Self { _file: file })
    }
}

/// Execute journaled commit of `fs_mutations` from `scratch_dir` into `workspace_dir`.
pub(crate) fn apply_workspace_commit(
    workspace_dir: &Path,
    scratch_dir: &Path,
    fs_mutations: &[FsMutation],
    baseline_snapshot: Option<&FsSnapshot>,
    baseline_hashes: &HashMap<PathBuf, [u8; 32]>,
    fault_hook: Option<&CommitHook>,
) -> Result<(), TrialError> {
    let ws = fs::canonicalize(workspace_dir).map_err(|e| TrialError::CommitFailed {
        reason: format!(
            "Target workspace {} does not exist or cannot be canonicalized: {e}",
            workspace_dir.display()
        ),
        recovery_needed: false,
        journal_path: None,
    })?;
    let sc = fs::canonicalize(scratch_dir).map_err(|e| TrialError::CommitFailed {
        reason: format!(
            "Scratch workspace {} cannot be canonicalized: {e}",
            scratch_dir.display()
        ),
        recovery_needed: false,
        journal_path: None,
    })?;

    let ws_mutex = workspace_process_mutex(&ws);
    let _thread_guard = ws_mutex.lock().unwrap_or_else(|e| e.into_inner());
    let _flock_guard = WorkspaceFlockGuard::acquire(&ws)?;

    let existing_journals = find_active_journals(&ws);
    if let Some(active) = existing_journals.first() {
        return Err(TrialError::CommitFailed {
            reason: format!(
                "Workspace contains an active unrecovered journal at {}",
                active.display()
            ),
            recovery_needed: true,
            journal_path: Some(active.clone()),
        });
    }

    let mut ops: BTreeMap<PathBuf, (PendingOp, &FsMutation)> = BTreeMap::new();
    for mutation in fs_mutations {
        if let Some(rel) = classify_relative_path(mutation.path(), &sc)? {
            let op = match mutation {
                FsMutation::Created { .. } | FsMutation::Modified { .. } => PendingOp::Apply,
                FsMutation::Deleted { .. } => PendingOp::Delete,
            };
            if ops.insert(rel.clone(), (op, mutation)).is_some() {
                return Err(TrialError::CommitFailed {
                    reason: format!("Duplicate filesystem mutations for path {}", rel.display()),
                    recovery_needed: false,
                    journal_path: None,
                });
            }
        }
    }

    if ops.is_empty() {
        return Ok(());
    }

    // Validate all target containment and workspace conflicts BEFORE creating journal/stage state.
    for rel in ops.keys() {
        assert_inside_workspace(&ws.join(rel), &ws)?;
    }
    detect_workspace_conflicts(&ws, &ops, baseline_snapshot, baseline_hashes)?;

    if let Some(hook) = fault_hook {
        hook(&CommitFaultStage::BeforeJournal).map_err(|reason| TrialError::CommitFailed {
            reason,
            recovery_needed: false,
            journal_path: None,
        })?;
    }

    let mut journal = TransactionJournal::create(&ws).map_err(|e| TrialError::CommitFailed {
        reason: format!("Failed to initialize transaction journal: {e}"),
        recovery_needed: false,
        journal_path: None,
    })?;
    let stage = tempfile::Builder::new()
        .prefix(".dex_stage_")
        .tempdir_in(&ws)
        .map_err(|e| TrialError::CommitFailed {
            reason: format!("Failed to create staging directory: {e}"),
            recovery_needed: false,
            journal_path: None,
        })?;

    let mut touched_dirs: HashSet<PathBuf> = HashSet::new();
    let mut deferred_dir_perms: Vec<(PathBuf, fs::Permissions)> = Vec::new();
    let result: Result<(), String> = (|| {
        for (idx, (rel, (op, _mutation))) in ops.iter().enumerate() {
            let target = ws.join(rel);
            let source = sc.join(rel);

            assert_inside_workspace(&target, &ws).map_err(|e| e.to_string())?;

            if *op == PendingOp::Apply && fs::symlink_metadata(&source).is_err() {
                continue;
            }

            if fs::symlink_metadata(&target).is_ok() {
                let backup_name = format!("bak_{idx}");
                let backup_path = journal.dir.join(&backup_name);
                journal
                    .record(JournalEntry::BackupTarget {
                        rel_path: rel.clone(),
                        backup_name,
                    })
                    .map_err(|e| format!("Journal backup record failure: {e}"))?;
                fs::rename(&target, &backup_path)
                    .map_err(|e| format!("Failed to journal original {}: {e}", target.display()))?;
                if let Some(parent) = target.parent() {
                    touched_dirs.insert(parent.to_path_buf());
                }
            }

            if *op == PendingOp::Apply {
                let mut missing_dirs = Vec::new();
                let mut probe = target.parent();
                while let Some(dir) = probe {
                    if dir == ws || fs::symlink_metadata(dir).is_ok() {
                        break;
                    }
                    missing_dirs.push(dir.to_path_buf());
                    probe = dir.parent();
                }
                // Log WAL directory/target intent BEFORE mutating workspace so crashes never leave untracked dirs.
                if let Some(existing_parent) = probe
                    && !missing_dirs.is_empty()
                {
                    touched_dirs.insert(existing_parent.to_path_buf());
                }
                for dir in missing_dirs.iter().rev() {
                    touched_dirs.insert(dir.clone());
                    if let Ok(rel_dir) = dir.strip_prefix(&ws) {
                        journal
                            .record(JournalEntry::CreatedDir {
                                rel_path: rel_dir.to_path_buf(),
                            })
                            .map_err(|e| format!("Journal mkdir record failure: {e}"))?;
                    }
                }
                if !journal.entries.iter().any(|e| match e {
                    JournalEntry::BackupTarget { rel_path, .. } => rel_path == rel,
                    JournalEntry::CreatedTarget { rel_path } => rel_path == rel,
                    JournalEntry::CreatedDir { .. } => false,
                }) {
                    journal
                        .record(JournalEntry::CreatedTarget {
                            rel_path: rel.clone(),
                        })
                        .map_err(|e| format!("Journal create record failure: {e}"))?;
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        format!("Failed to create parent {}: {e}", parent.display())
                    })?;
                }

                let src_meta = fs::symlink_metadata(&source)
                    .map_err(|e| format!("Missing scratch source {}: {e}", source.display()))?;
                if src_meta.file_type().is_symlink() {
                    let link_target = fs::read_link(&source)
                        .map_err(|e| format!("Failed to readlink {}: {e}", source.display()))?;
                    let staged = stage.path().join(format!("s_{idx}"));
                    std::os::unix::fs::symlink(link_target, &staged)
                        .map_err(|e| format!("Failed to stage symlink: {e}"))?;
                    fs::rename(&staged, &target).map_err(|e| {
                        format!("Failed to commit symlink {}: {e}", target.display())
                    })?;
                } else if src_meta.is_dir() {
                    fs::create_dir_all(&target)
                        .map_err(|e| format!("Failed to create dir {}: {e}", target.display()))?;
                    deferred_dir_perms.push((target.clone(), src_meta.permissions()));
                } else if src_meta.is_file() {
                    let staged = stage.path().join(format!("f_{idx}"));
                    copy_file_durable(&source, &staged, &src_meta)?;
                    fs::rename(&staged, &target)
                        .map_err(|e| format!("Failed to commit file {}: {e}", target.display()))?;
                } else {
                    return Err(format!(
                        "Unsupported scratch file type at {}: only files, directories, and symlinks can be committed",
                        source.display()
                    ));
                }

                if let Some(parent) = target.parent() {
                    touched_dirs.insert(parent.to_path_buf());
                }
            }

            if let Some(hook) = fault_hook {
                hook(&CommitFaultStage::AfterMutation { index: idx })?;
            }
        }

        // Apply directory modes deepest-first after committing children inside them.
        for (dir, perms) in deferred_dir_perms.into_iter().rev() {
            fs::set_permissions(&dir, perms)
                .map_err(|e| format!("Failed setting permissions on {}: {e}", dir.display()))?;
        }

        if let Some(hook) = fault_hook {
            hook(&CommitFaultStage::BeforeCommitFinalize)?;
        }

        for dir in &touched_dirs {
            fsync_dir(dir).map_err(|e| format!("Failed fsyncing dir {}: {e}", dir.display()))?;
        }
        journal
            .set_status(JournalStatus::Committed)
            .map_err(|e| format!("Failed to finalize journal status: {e}"))?;
        Ok(())
    })();

    drop(stage);

    match result {
        Ok(()) => {
            fs::remove_dir_all(&journal.dir).map_err(|e| TrialError::CommitFailed {
                reason: format!(
                    "Commit succeeded but cleanup of committed journal {} failed: {e}",
                    journal.dir.display()
                ),
                recovery_needed: true,
                journal_path: Some(journal.dir.clone()),
            })?;
            Ok(())
        }
        Err(reason) => {
            if let Some(hook) = fault_hook
                && let Err(inject_err) = hook(&CommitFaultStage::BeforeRestore)
            {
                let _ = journal.set_status(JournalStatus::RecoveryNeeded);
                return Err(TrialError::CommitFailed {
                    reason: format!("{reason} (recovery aborted by hook: {inject_err})"),
                    recovery_needed: true,
                    journal_path: Some(journal.dir.clone()),
                });
            }
            match journal.restore_and_cleanup(&ws) {
                Ok(()) => Err(TrialError::CommitFailed {
                    reason,
                    recovery_needed: false,
                    journal_path: None,
                }),
                Err(recovery_err) => Err(TrialError::CommitFailed {
                    reason: format!("{reason}; {recovery_err}"),
                    recovery_needed: true,
                    journal_path: Some(journal.dir.clone()),
                }),
            }
        }
    }
}

fn detect_workspace_conflicts(
    ws: &Path,
    ops: &BTreeMap<PathBuf, (PendingOp, &FsMutation)>,
    baseline_snapshot: Option<&FsSnapshot>,
    baseline_hashes: &HashMap<PathBuf, [u8; 32]>,
) -> Result<(), TrialError> {
    let Some(snapshot) = baseline_snapshot else {
        return Ok(());
    };

    for (rel, (_op, mutation)) in ops {
        let ws_path = ws.join(rel);
        let current_meta = fs::symlink_metadata(&ws_path);
        let baseline_rec = snapshot.records.get(rel);

        match (baseline_rec, current_meta) {
            (None, Ok(_)) => {
                return Err(TrialError::WorkspaceConflict(format!(
                    "Path {} did not exist at trial start but now exists in workspace",
                    rel.display()
                )));
            }
            (None, Err(err))
                if err.kind() == std::io::ErrorKind::NotFound
                    || is_replaced_non_dir_ancestor(rel, &err, snapshot, ops) => {}
            (None, Err(err)) => {
                return Err(TrialError::WorkspaceConflict(format!(
                    "Unable to inspect workspace path {}: {err}",
                    rel.display()
                )));
            }
            (Some(_), Err(err)) => {
                return Err(TrialError::WorkspaceConflict(format!(
                    "Baseline path {} was removed or became inaccessible in workspace ({err})",
                    rel.display()
                )));
            }
            (Some(prev), Ok(curr)) => {
                if prev.ino != curr.ino()
                    || prev.mode != curr.mode()
                    || prev.size != curr.size()
                    || prev.mtime_sec != curr.mtime()
                    || u32::try_from(curr.mtime_nsec()).ok() != Some(prev.mtime_nsec)
                {
                    let label = match mutation {
                        FsMutation::Created { .. } => "created",
                        FsMutation::Modified { .. } => "modified",
                        FsMutation::Deleted { .. } => "deleted",
                    };
                    return Err(TrialError::WorkspaceConflict(format!(
                        "Workspace file {} changed externally since trial creation (mutation {label})",
                        rel.display(),
                    )));
                }
                if curr.file_type().is_file() {
                    let expected_hash = mutation
                        .capture_info()
                        .and_then(|c| c.original_sha256)
                        .or_else(|| baseline_hashes.get(rel).copied());
                    if let Some(expected) = expected_hash {
                        let actual = sha256_file(&ws_path).map_err(|e| {
                            TrialError::WorkspaceConflict(format!(
                                "Failed hashing workspace file {}: {e}",
                                rel.display()
                            ))
                        })?;
                        if actual != expected {
                            return Err(TrialError::WorkspaceConflict(format!(
                                "Workspace file {} content digest changed since trial creation",
                                rel.display()
                            )));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn is_replaced_non_dir_ancestor(
    rel: &Path,
    err: &std::io::Error,
    snapshot: &FsSnapshot,
    ops: &BTreeMap<PathBuf, (PendingOp, &FsMutation)>,
) -> bool {
    if err.kind() != std::io::ErrorKind::NotADirectory && err.raw_os_error() != Some(libc::ENOTDIR)
    {
        return false;
    }
    rel.ancestors()
        .skip(1)
        .take_while(|anc| !anc.as_os_str().is_empty())
        .any(|anc| {
            snapshot
                .records
                .get(anc)
                .is_some_and(|rec| (rec.mode & 0o170000) != 0o040000)
                && ops.get(anc).is_some_and(|(op, _)| *op == PendingOp::Apply)
        })
}

fn classify_relative_path(raw: &Path, scratch: &Path) -> Result<Option<PathBuf>, TrialError> {
    let rel = if raw.is_absolute() {
        let canonical_parent = raw
            .parent()
            .and_then(|p| fs::canonicalize(p).ok())
            .unwrap_or_else(|| raw.parent().unwrap_or(raw).to_path_buf());
        let Some(file_name) = raw.file_name() else {
            return Ok(None);
        };
        let normalized = canonical_parent.join(file_name);
        let Ok(stripped) = normalized.strip_prefix(scratch) else {
            return Ok(None);
        };
        stripped.to_path_buf()
    } else {
        raw.to_path_buf()
    };

    let mut clean = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => clean.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(TrialError::WorkspaceConflict(format!(
                    "Refusing unsafe relative path {}",
                    raw.display()
                )));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Ok(None);
    }
    if clean.components().next().is_some_and(|c| {
        let s = c.as_os_str().to_string_lossy();
        s.starts_with(".dex_journal_") || s.starts_with(".dex_stage_")
    }) {
        return Err(TrialError::WorkspaceConflict(format!(
            "Refusing mutation targeting reserved internal path {}",
            clean.display()
        )));
    }
    Ok(Some(clean))
}

fn assert_inside_workspace(target: &Path, canonical_ws: &Path) -> Result<(), TrialError> {
    let mut probe = target.parent().unwrap_or(canonical_ws).to_path_buf();
    while fs::symlink_metadata(&probe).is_err() {
        if !probe.pop() {
            return Err(TrialError::WorkspaceConflict(format!(
                "Refusing commit outside workspace: {}",
                target.display()
            )));
        }
    }
    let resolved_parent = fs::canonicalize(&probe).map_err(|e| TrialError::CommitFailed {
        reason: format!("Failed to resolve parent {}: {e}", probe.display()),
        recovery_needed: false,
        journal_path: None,
    })?;
    if !resolved_parent.starts_with(canonical_ws) {
        return Err(TrialError::WorkspaceConflict(format!(
            "Refusing to apply mutation outside workspace via symlink: {}",
            target.display()
        )));
    }
    Ok(())
}

fn copy_file_durable(src: &Path, dst: &Path, src_meta: &fs::Metadata) -> Result<(), String> {
    let mut reader = fs::File::open(src).map_err(|e| format!("open {}: {e}", src.display()))?;
    let mut writer = fs::File::create(dst).map_err(|e| format!("create {}: {e}", dst.display()))?;
    std::io::copy(&mut reader, &mut writer)
        .map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
    writer
        .flush()
        .map_err(|e| format!("flush {}: {e}", dst.display()))?;
    writer
        .sync_all()
        .map_err(|e| format!("fsync {}: {e}", dst.display()))?;
    fs::set_permissions(dst, src_meta.permissions())
        .map_err(|e| format!("chmod {}: {e}", dst.display()))?;
    Ok(())
}
