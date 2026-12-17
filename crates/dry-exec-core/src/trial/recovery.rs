//! Persistent transaction journal and workspace crash recovery.

use crate::delta::digest::{hex_decode, hex_encode};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

const JOURNAL_MAGIC: &str = "DRYEXEC_JOURNAL_V1";
const JOURNAL_MANIFEST: &str = "journal.manifest";

/// Status of an on-disk commit transaction journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalStatus {
    Prepared,
    RollingBack,
    Committed,
    RecoveryNeeded,
}

impl JournalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "PREPARED",
            Self::RollingBack => "ROLLING_BACK",
            Self::Committed => "COMMITTED",
            Self::RecoveryNeeded => "RECOVERY_NEEDED",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "PREPARED" => Some(Self::Prepared),
            "ROLLING_BACK" => Some(Self::RollingBack),
            "COMMITTED" => Some(Self::Committed),
            "RECOVERY_NEEDED" => Some(Self::RecoveryNeeded),
            _ => None,
        }
    }
}

/// Recorded pre-commit backup or new-entry creation inside the journal manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalEntry {
    /// A brand-new target path that did not exist before commit started.
    CreatedTarget { rel_path: PathBuf },
    /// An existing target moved into the journal before replacement/deletion.
    BackupTarget {
        rel_path: PathBuf,
        backup_name: String,
    },
    /// Empty parent directory created while applying a nested path.
    CreatedDir { rel_path: PathBuf },
}

/// On-disk journal stored in `<workspace>/.dex_journal_<id>/journal.manifest`.
pub struct TransactionJournal {
    pub dir: PathBuf,
    workspace: PathBuf,
    pub status: JournalStatus,
    pub entries: Vec<JournalEntry>,
}

impl TransactionJournal {
    /// Initialize a new persistent journal directory inside `workspace`.
    pub fn create(workspace: &Path) -> std::io::Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix(".dex_journal_")
            .tempdir_in(workspace)?
            .keep();
        let journal = Self {
            dir,
            workspace: workspace.to_path_buf(),
            status: JournalStatus::Prepared,
            entries: Vec::new(),
        };
        journal.flush_manifest()?;
        Ok(journal)
    }

    /// Record a new journal step and durably sync the manifest before touching `workspace`.
    pub fn record(&mut self, entry: JournalEntry) -> std::io::Result<()> {
        self.entries.push(entry);
        self.flush_manifest()
    }

    /// Transition journal status durably on disk.
    pub fn set_status(&mut self, status: JournalStatus) -> std::io::Result<()> {
        self.status = status;
        self.flush_manifest()
    }

    /// Rewrite `journal.manifest` atomically via staging file + sync_all + rename.
    pub fn flush_manifest(&self) -> std::io::Result<()> {
        let manifest_path = self.dir.join(JOURNAL_MANIFEST);
        let tmp_path = self.dir.join("journal.manifest.tmp");

        let mut content = String::new();
        content.push_str(JOURNAL_MAGIC);
        content.push('\n');
        content.push_str("WORKSPACE_HEX=");
        content.push_str(&hex_encode(self.workspace.as_os_str().as_bytes()));
        content.push('\n');
        content.push_str("STATUS=");
        content.push_str(self.status.as_str());
        content.push('\n');

        for entry in &self.entries {
            match entry {
                JournalEntry::CreatedTarget { rel_path } => {
                    content.push_str("CREATED ");
                    content.push_str(&hex_encode(rel_path.as_os_str().as_bytes()));
                    content.push('\n');
                }
                JournalEntry::BackupTarget {
                    rel_path,
                    backup_name,
                } => {
                    content.push_str("BACKUP ");
                    content.push_str(&hex_encode(rel_path.as_os_str().as_bytes()));
                    content.push(' ');
                    content.push_str(backup_name);
                    content.push('\n');
                }
                JournalEntry::CreatedDir { rel_path } => {
                    content.push_str("DIR ");
                    content.push_str(&hex_encode(rel_path.as_os_str().as_bytes()));
                    content.push('\n');
                }
            }
        }

        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, &manifest_path)?;
        fsync_dir(&self.dir)?;
        Ok(())
    }

    /// Load an existing transaction journal from disk for inspection or crash recovery.
    pub fn load(journal_dir: &Path) -> Result<Self, String> {
        let manifest_path = journal_dir.join(JOURNAL_MANIFEST);
        let raw = fs::read_to_string(&manifest_path).map_err(|e| {
            format!(
                "Failed to read journal manifest {}: {e}",
                manifest_path.display()
            )
        })?;
        let mut lines = raw.lines();
        let magic = lines.next().unwrap_or_default();
        if magic != JOURNAL_MAGIC {
            return Err(format!("Unsupported journal header: {magic:?}"));
        }

        let mut workspace: Option<PathBuf> = None;
        let mut status: Option<JournalStatus> = None;
        let mut entries = Vec::new();

        for line in lines {
            if let Some(hex_ws) = line.strip_prefix("WORKSPACE_HEX=") {
                let bytes = hex_decode(hex_ws)?;
                if bytes.is_empty() {
                    return Err("Empty WORKSPACE_HEX in journal".to_string());
                }
                workspace = Some(PathBuf::from(OsString::from_vec(bytes)));
            } else if let Some(raw_status) = line.strip_prefix("STATUS=") {
                status = JournalStatus::parse(raw_status);
            } else if let Some(hex_rel) = line.strip_prefix("CREATED ") {
                entries.push(JournalEntry::CreatedTarget {
                    rel_path: decode_rel_path(hex_rel)?,
                });
            } else if let Some(rest) = line.strip_prefix("BACKUP ") {
                let (hex_rel, backup_name) = rest
                    .split_once(' ')
                    .ok_or_else(|| "Malformed BACKUP entry in journal".to_string())?;
                validate_backup_name(backup_name)?;
                entries.push(JournalEntry::BackupTarget {
                    rel_path: decode_rel_path(hex_rel)?,
                    backup_name: backup_name.to_string(),
                });
            } else if let Some(hex_rel) = line.strip_prefix("DIR ") {
                entries.push(JournalEntry::CreatedDir {
                    rel_path: decode_rel_path(hex_rel)?,
                });
            } else if !line.trim().is_empty() {
                return Err(format!("Unknown directive in journal manifest: {line:?}"));
            }
        }

        let workspace = workspace.ok_or_else(|| "Journal missing WORKSPACE_HEX".to_string())?;
        let status = status.ok_or_else(|| "Journal missing valid STATUS".to_string())?;

        Ok(Self {
            dir: journal_dir.to_path_buf(),
            workspace,
            status,
            entries,
        })
    }

    /// Replay backup restorations and remove newly created entries to restore `workspace`.
    ///
    /// On clean completion removes the journal directory; on failure marks `RECOVERY_NEEDED` and
    /// preserves the journal and backup payloads on disk.
    pub fn restore_and_cleanup(&mut self, workspace: &Path) -> Result<(), String> {
        if let (Ok(expected), Ok(actual)) = (
            fs::canonicalize(&self.workspace),
            fs::canonicalize(workspace),
        ) && expected != actual
        {
            return Err(format!(
                "Journal belongs to workspace {} rather than {}",
                expected.display(),
                actual.display()
            ));
        }

        let mut errors = Vec::new();
        if let Err(err) = self.set_status(JournalStatus::RollingBack) {
            errors.push(format!("update journal status: {err}"));
        }

        for entry in self.entries.iter().rev() {
            match entry {
                JournalEntry::CreatedTarget { rel_path } => {
                    let target = workspace.join(rel_path);
                    if let Err(err) = remove_path_if_exists(&target) {
                        errors.push(format!("remove {}: {err}", target.display()));
                    }
                }
                JournalEntry::BackupTarget {
                    rel_path,
                    backup_name,
                } => {
                    let target = workspace.join(rel_path);
                    let backup = self.dir.join(backup_name);
                    // Only replace `target` when `backup` actually exists on disk; a crash between
                    // writing the journal intent and renaming `target` leaves `target` intact.
                    if fs::symlink_metadata(&backup).is_err() {
                        continue;
                    }
                    if fs::symlink_metadata(&target).is_ok()
                        && let Err(err) = remove_path_if_exists(&target)
                    {
                        errors.push(format!("replace {}: {err}", target.display()));
                        continue;
                    }
                    if let Some(parent) = target.parent()
                        && let Err(err) = fs::create_dir_all(parent)
                    {
                        errors.push(format!("mkdir {}: {err}", parent.display()));
                        continue;
                    }
                    if let Err(err) = fs::rename(&backup, &target) {
                        errors.push(format!(
                            "restore {} -> {}: {err}",
                            backup.display(),
                            target.display()
                        ));
                    } else if let Some(parent) = target.parent()
                        && let Err(err) = fsync_dir(parent)
                    {
                        errors.push(format!("fsync {}: {err}", parent.display()));
                    }
                }
                JournalEntry::CreatedDir { .. } => {}
            }
        }

        for entry in self.entries.iter().rev() {
            if let JournalEntry::CreatedDir { rel_path } = entry {
                match fs::remove_dir(workspace.join(rel_path)) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) if err.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
                    Err(err) => errors.push(format!("rmdir {}: {err}", rel_path.display())),
                }
            }
        }

        if errors.is_empty()
            && let Err(err) = fsync_dir(workspace)
        {
            errors.push(format!("fsync {}: {err}", workspace.display()));
        }

        if errors.is_empty()
            && let Err(err) = fs::remove_dir_all(&self.dir)
        {
            errors.push(format!("remove journal {}: {err}", self.dir.display()));
        }

        if errors.is_empty() {
            Ok(())
        } else {
            let _ = self.set_status(JournalStatus::RecoveryNeeded);
            Err(format!(
                "Incomplete recovery; original backups preserved in {}: {}",
                self.dir.display(),
                errors.join("; ")
            ))
        }
    }
}

/// Find any existing uncleaned `.dex_journal_*` directories directly inside `workspace`.
pub fn find_active_journals(workspace: &Path) -> Vec<PathBuf> {
    find_prefixed_subdirs(workspace, ".dex_journal_")
}

fn find_prefixed_subdirs(workspace: &Path, prefix: &str) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(workspace) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| name.starts_with(prefix))
                && fs::symlink_metadata(path)
                    .is_ok_and(|meta| meta.is_dir() && !meta.file_type().is_symlink())
        })
        .collect();
    found.sort();
    found
}

/// Recover all pending/failed commit journals inside `workspace` after an interrupted commit.
pub fn recover_workspace_journals(workspace: &Path) -> Result<usize, String> {
    let journals = find_active_journals(workspace);
    let mut recovered = 0usize;
    for dir in journals {
        let mut journal = TransactionJournal::load(&dir)?;
        if journal.status == JournalStatus::Committed {
            fs::remove_dir_all(&dir).map_err(|e| {
                format!("Failed to remove committed journal {}: {e}", dir.display())
            })?;
        } else {
            journal.restore_and_cleanup(workspace)?;
        }
        recovered += 1;
    }
    for stage_dir in find_prefixed_subdirs(workspace, ".dex_stage_") {
        fs::remove_dir_all(&stage_dir).map_err(|e| {
            format!(
                "Failed to remove orphaned staging dir {}: {e}",
                stage_dir.display()
            )
        })?;
    }
    Ok(recovered)
}

pub(crate) fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    let file = fs::File::open(dir)?;
    file.sync_all()
}

fn remove_path_if_exists(path: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                fs::remove_dir_all(path)
            } else {
                fs::remove_file(path)
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn decode_rel_path(hex_str: &str) -> Result<PathBuf, String> {
    let bytes = hex_decode(hex_str)?;
    if bytes.is_empty() {
        return Err("Empty relative path in journal manifest".to_string());
    }
    let rel = PathBuf::from(OsString::from_vec(bytes));
    if rel.as_os_str().is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(format!("Unsafe path in journal manifest: {:?}", rel));
    }
    Ok(rel)
}

fn validate_backup_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.contains(['/', '\\', '\0']) {
        return Err(format!("Unsafe backup filename in journal: {name:?}"));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(format!("Unsafe backup filename in journal: {name:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use tempfile::tempdir;

    #[test]
    fn recovery_preserves_target_when_crash_happens_before_backup_rename() {
        let dir = tempdir().unwrap();
        let ws = dir.path();
        fs::write(ws.join("intact.txt"), "must-not-be-deleted").unwrap();

        let mut journal = TransactionJournal::create(ws).unwrap();
        journal
            .record(JournalEntry::BackupTarget {
                rel_path: PathBuf::from("intact.txt"),
                backup_name: "bak_never_created".to_string(),
            })
            .unwrap();
        drop(journal);

        let recovered = recover_workspace_journals(ws).unwrap();
        assert_eq!(recovered, 1);
        assert_eq!(
            fs::read_to_string(ws.join("intact.txt")).unwrap(),
            "must-not-be-deleted"
        );
        assert!(find_active_journals(ws).is_empty());
    }

    #[test]
    fn malformed_journal_manifest_and_unsafe_paths_fail_explicitly() {
        let dir = tempdir().unwrap();
        let bad_dir = dir.path().join(".dex_journal_bad");
        fs::create_dir_all(&bad_dir).unwrap();
        fs::write(bad_dir.join(JOURNAL_MANIFEST), "WRONG_MAGIC\n").unwrap();
        assert!(TransactionJournal::load(&bad_dir).is_err());

        fs::write(
            bad_dir.join(JOURNAL_MANIFEST),
            "DRYEXEC_JOURNAL_V1\nSTATUS=BOGUS\n",
        )
        .unwrap();
        assert!(TransactionJournal::load(&bad_dir).is_err());

        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
        let traversal_hex = hex_encode(b"../escape.txt");
        assert!(decode_rel_path(&traversal_hex).is_err());
        let abs_hex = hex_encode(b"/etc/passwd");
        assert!(decode_rel_path(&abs_hex).is_err());
        assert!(decode_rel_path("").is_err());
        assert!(decode_rel_path(&hex_encode(b".")).is_err());
        assert!(validate_backup_name("../pwn").is_err());
        assert!(validate_backup_name(".").is_err());
        assert!(validate_backup_name("bak_0").is_ok());

        let ws_hex = hex_encode(dir.path().as_os_str().as_bytes());
        fs::write(
            bad_dir.join(JOURNAL_MANIFEST),
            format!("DRYEXEC_JOURNAL_V1\nWORKSPACE_HEX={ws_hex}\nSTATUS=PREPARED\nUNKNOWN x\n"),
        )
        .unwrap();
        assert!(TransactionJournal::load(&bad_dir).is_err());

        fs::write(
            bad_dir.join(JOURNAL_MANIFEST),
            format!("DRYEXEC_JOURNAL_V1\nWORKSPACE_HEX={ws_hex}\nSTATUS=PREPARED\nBACKUP 612e747874 ../escape\n"),
        )
        .unwrap();
        assert!(TransactionJournal::load(&bad_dir).is_err());
    }

    proptest! {
        #[test]
        fn safe_relative_paths_roundtrip_and_parent_traversal_is_rejected(
            seg in "[a-z0-9_-]{1,12}"
        ) {
            let safe = format!("dir/{seg}.txt");
            let encoded = hex_encode(safe.as_bytes());
            let decoded = decode_rel_path(&encoded).unwrap();
            prop_assert_eq!(decoded, PathBuf::from(safe));

            let unsafe_rel = format!("{seg}/../{seg}");
            prop_assert!(decode_rel_path(&hex_encode(unsafe_rel.as_bytes())).is_err());
        }
    }
}
