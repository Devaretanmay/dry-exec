//! State-machine lifecycle and commit authorization for isolated workspace trials.

use crate::decision::{Choice, DecisionReceipt, Noul};
use crate::delta::{FsSnapshot, StateDelta};
use crate::trial::commit::{CommitHook, apply_workspace_commit};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tempfile::TempDir;

/// Observable lifecycle state of a workspace trial handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrialState {
    Running = 0,
    PendingReview = 1,
    Committing = 2,
    Committed = 3,
    RolledBack = 4,
    Failed = 5,
    RecoveryNeeded = 6,
}

/// Explicit caller authorization mode required by `TrialHandle::commit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitAuthorization {
    /// Permits commit only when `choice == Choice::Allowed` and `noul_trigger == Noul::AutoCommit`.
    Normal = 0,
    /// Permits commit when `choice == Choice::Allowed` even if `noul_trigger == Noul::Escalate`.
    /// Never overrides `Choice::Blocked`, `Choice::Violated`, or missing receipts.
    ApproveEscalated = 1,
}

/// Error variants surfaced by trial setup, execution, inspection, or commit.
#[derive(Debug, thiserror::Error)]
pub enum TrialError {
    #[error("Invalid trial argument: {0}")]
    InvalidArgument(String),
    #[error("Isolation boundary setup failed: {0}")]
    IsolationSetup(String),
    #[error("Boundary violation intercepted (syscall {syscall_nr} at {instruction_pointer:#x})")]
    SyscallViolation {
        syscall_nr: u32,
        instruction_pointer: u64,
    },
    #[error("Trial execution timed out after {timeout_ms}ms")]
    Timeout { timeout_ms: u64 },
    #[error("State delta computation failed: {0}")]
    DeltaComputation(String),
    #[error("Commit refused by decision authorization: {0}")]
    EscalationRequired(String),
    #[error("Workspace modified concurrently since trial started: {0}")]
    WorkspaceConflict(String),
    #[error("Invalid trial lifecycle state: {0}")]
    InvalidState(String),
    #[error("Commit failed ({reason})")]
    CommitFailed {
        reason: String,
        recovery_needed: bool,
        journal_path: Option<PathBuf>,
    },
}

/// Evaluate strict commit authorization against a System-One receipt.
pub fn authorize_commit(
    receipt: Option<&DecisionReceipt>,
    authorization: CommitAuthorization,
) -> Result<(), TrialError> {
    let Some(receipt) = receipt else {
        return Err(TrialError::EscalationRequired(
            "Commit refused: missing System-One decision receipt".to_string(),
        ));
    };

    match receipt.choice {
        Choice::Blocked => Err(TrialError::EscalationRequired(format!(
            "Commit refused for blocked trial (choice=blocked): {}",
            receipt.reason
        ))),
        Choice::Violated => Err(TrialError::EscalationRequired(format!(
            "Commit refused for rule-violated trial (choice=violated): {}",
            receipt.reason
        ))),
        Choice::Allowed => match receipt.noul_trigger {
            Noul::AutoCommit => Ok(()),
            Noul::Escalate => match authorization {
                CommitAuthorization::ApproveEscalated => Ok(()),
                CommitAuthorization::Normal => Err(TrialError::EscalationRequired(format!(
                    "Escalated trial requires explicit CommitAuthorization::ApproveEscalated: {}",
                    receipt.reason
                ))),
            },
        },
    }
}

struct TrialInner {
    state: TrialState,
    trial_root: Option<TempDir>,
    recovery_journal_path: Option<PathBuf>,
}

/// Owns a completed isolated trial awaiting inspection and explicit commit or rollback.
pub struct TrialHandle {
    delta: StateDelta,
    decision: Option<DecisionReceipt>,
    workspace_dir: Option<PathBuf>,
    scratch_dir: PathBuf,
    baseline_snapshot: Option<FsSnapshot>,
    baseline_hashes: HashMap<PathBuf, [u8; 32]>,
    inner: Mutex<TrialInner>,
}

impl TrialHandle {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        delta: StateDelta,
        decision: Option<DecisionReceipt>,
        workspace_dir: Option<PathBuf>,
        scratch_dir: PathBuf,
        trial_root: TempDir,
        baseline_snapshot: Option<FsSnapshot>,
        baseline_hashes: HashMap<PathBuf, [u8; 32]>,
    ) -> Self {
        Self {
            delta,
            decision,
            workspace_dir,
            scratch_dir,
            baseline_snapshot,
            baseline_hashes,
            inner: Mutex::new(TrialInner {
                state: TrialState::PendingReview,
                trial_root: Some(trial_root),
                recovery_journal_path: None,
            }),
        }
    }

    /// Captured deterministic state delta for caller inspection.
    pub fn delta(&self) -> &StateDelta {
        &self.delta
    }

    /// Evaluated System-One decision receipt.
    pub fn decision(&self) -> Option<&DecisionReceipt> {
        self.decision.as_ref()
    }

    /// Target workspace directory configured for this trial, if any.
    pub fn workspace_dir(&self) -> Option<&Path> {
        self.workspace_dir.as_deref()
    }

    /// Scratch workspace copy path used during isolation while pending review.
    pub fn scratch_dir(&self) -> &Path {
        &self.scratch_dir
    }

    /// Current lifecycle state of this trial.
    pub fn state(&self) -> TrialState {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).state
    }

    /// Path to preserved recovery journal when `state() == TrialState::RecoveryNeeded`.
    pub fn recovery_journal_path(&self) -> Option<PathBuf> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recovery_journal_path
            .clone()
    }

    /// Discard scratch state cleanly, leaving `workspace_dir` untouched.
    pub fn rollback(&self) -> Result<(), TrialError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match guard.state {
            TrialState::PendingReview | TrialState::Failed => {
                guard.state = TrialState::RolledBack;
                if let Some(root) = guard.trial_root.take() {
                    remove_tempdir_tolerant(root);
                }
                Ok(())
            }
            TrialState::Committed | TrialState::RolledBack => Ok(()),
            TrialState::Committing => Err(TrialError::InvalidState(
                "Cannot roll back while commit is actively in progress".to_string(),
            )),
            TrialState::Running => Err(TrialError::InvalidState(
                "Trial is still running".to_string(),
            )),
            TrialState::RecoveryNeeded => Err(TrialError::InvalidState(
                "Trial requires workspace recovery; inspect recovery_journal_path".to_string(),
            )),
        }
    }

    /// Commit staged changes to `workspace_dir` using journaled recovery semantics.
    pub fn commit(&self, authorization: CommitAuthorization) -> Result<(), TrialError> {
        self.commit_with_hook(authorization, None)
    }

    /// Internal commit entrypoint supporting deterministic fault injection in verification tests.
    #[doc(hidden)]
    pub fn commit_with_hook(
        &self,
        authorization: CommitAuthorization,
        fault_hook: Option<&CommitHook>,
    ) -> Result<(), TrialError> {
        authorize_commit(self.decision.as_ref(), authorization)?;

        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            match guard.state {
                TrialState::Committed => return Ok(()),
                TrialState::PendingReview => {
                    guard.state = TrialState::Committing;
                }
                TrialState::RolledBack => {
                    return Err(TrialError::InvalidState(
                        "Cannot commit a trial that has already been rolled back".to_string(),
                    ));
                }
                TrialState::Committing => {
                    return Err(TrialError::InvalidState(
                        "Concurrent commit rejected: trial commit already in progress".to_string(),
                    ));
                }
                TrialState::RecoveryNeeded => {
                    return Err(TrialError::InvalidState(
                        "Commit blocked: incomplete recovery journal present".to_string(),
                    ));
                }
                TrialState::Running | TrialState::Failed => {
                    return Err(TrialError::InvalidState(
                        "Trial is not in PendingReview state".to_string(),
                    ));
                }
            }
        }

        let commit_result = if let Some(ref workspace_dir) = self.workspace_dir {
            apply_workspace_commit(
                workspace_dir,
                &self.scratch_dir,
                &self.delta.fs_mutations,
                self.baseline_snapshot.as_ref(),
                &self.baseline_hashes,
                fault_hook,
            )
        } else {
            Ok(())
        };

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match commit_result {
            Ok(()) => {
                guard.state = TrialState::Committed;
                if let Some(root) = guard.trial_root.take() {
                    remove_tempdir_tolerant(root);
                }
                Ok(())
            }
            Err(err) => {
                match &err {
                    TrialError::CommitFailed {
                        recovery_needed: true,
                        journal_path,
                        ..
                    } => {
                        guard.state = TrialState::RecoveryNeeded;
                        guard.recovery_journal_path = journal_path.clone();
                    }
                    _ => {
                        // Workspace remains intact; allow retry or explicit rollback.
                        guard.state = TrialState::PendingReview;
                    }
                }
                Err(err)
            }
        }
    }
}

impl Drop for TrialHandle {
    fn drop(&mut self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.state == TrialState::PendingReview {
            guard.state = TrialState::RolledBack;
            if let Some(root) = guard.trial_root.take() {
                remove_tempdir_tolerant(root);
            }
        }
        // When `state == TrialState::RecoveryNeeded`, `recovery_journal_path` in the workspace is
        // intentionally untouched so callers can recover after process inspection/restart.
    }
}

/// Drop a temporary directory, relaxing read-only (`0o555`) permissions if initial removal fails.
pub(crate) fn remove_tempdir_tolerant(dir: TempDir) {
    let path = dir.path().to_path_buf();
    if dir.close().is_ok() {
        return;
    }
    relax_permissions_recursive(&path);
    let _ = std::fs::remove_dir_all(&path);
}

fn relax_permissions_recursive(root: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let Ok(meta) = std::fs::symlink_metadata(root) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        let mode = meta.permissions().mode();
        if (mode & 0o700) != 0o700 {
            let _ = std::fs::set_permissions(root, std::fs::Permissions::from_mode(mode | 0o700));
        }
        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                relax_permissions_recursive(&entry.path());
            }
        }
    }
}
