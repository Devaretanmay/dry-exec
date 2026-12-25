//! Integration and adversarial failure tests for `dry_exec_core::trial`.

use dry_exec_core::decision::{Choice, DecisionReceipt, Noul, ReversibilityClass, Score};
use dry_exec_core::delta::{FsMutation, FsSnapshot};
use dry_exec_core::trial::{
    CommitAuthorization, CommitFaultStage, CommitHook, DEFAULT_AUTO_COMMIT_THRESHOLD,
    ResourceLimits, SecurityLevel, TrialConfig, TrialError, TrialState, authorize_commit,
    find_active_journals, recover_workspace_journals, run_workspace_trial,
};
use std::fs;
use std::sync::{Arc, Barrier};
use std::time::Instant;
use tempfile::tempdir;

#[test]
fn preserves_default_half_risk_threshold() {
    assert!((DEFAULT_AUTO_COMMIT_THRESHOLD - 0.5).abs() < f32::EPSILON);
    let cfg = TrialConfig::new(None, vec!["/bin/sh".into(), "-c".into(), "true".into()]);
    assert!((cfg.auto_commit_threshold - 0.5).abs() < f32::EPSILON);
}

#[test]
fn authorize_commit_enforces_decision_matrix() {
    assert!(matches!(
        authorize_commit(None, CommitAuthorization::Normal),
        Err(TrialError::EscalationRequired(_))
    ));
    assert!(matches!(
        authorize_commit(None, CommitAuthorization::ApproveEscalated),
        Err(TrialError::EscalationRequired(_))
    ));

    let allowed_auto = DecisionReceipt {
        choice: Choice::Allowed,
        reversibility_class: ReversibilityClass::R1,
        risk_score: Score::new(0.1),
        noul_trigger: Noul::AutoCommit,
        reason: "ok".into(),
    };
    assert!(authorize_commit(Some(&allowed_auto), CommitAuthorization::Normal).is_ok());

    let allowed_escalate = DecisionReceipt {
        choice: Choice::Allowed,
        reversibility_class: ReversibilityClass::R2,
        risk_score: Score::new(0.8),
        noul_trigger: Noul::Escalate,
        reason: "high risk".into(),
    };
    assert!(matches!(
        authorize_commit(Some(&allowed_escalate), CommitAuthorization::Normal),
        Err(TrialError::EscalationRequired(_))
    ));
    assert!(
        authorize_commit(
            Some(&allowed_escalate),
            CommitAuthorization::ApproveEscalated
        )
        .is_ok()
    );

    for bad_choice in [Choice::Blocked, Choice::Violated] {
        let bad_receipt = DecisionReceipt {
            choice: bad_choice,
            reversibility_class: ReversibilityClass::R3,
            risk_score: Score::new(0.9),
            noul_trigger: Noul::Escalate,
            reason: "bad".into(),
        };
        assert!(matches!(
            authorize_commit(Some(&bad_receipt), CommitAuthorization::ApproveEscalated),
            Err(TrialError::EscalationRequired(_))
        ));
    }
}

#[test]
fn workspace_trial_commit_and_rollback_match_core_contract() {
    let dir = tempdir().unwrap();
    let ws = dir.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("state.txt"), "before").unwrap();
    fs::write(ws.join("keep.txt"), "keep").unwrap();

    let cfg = TrialConfig::new(
        Some(ws.clone()),
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "printf after > state.txt; printf created > created.txt; rm keep.txt".into(),
        ],
    );
    let trial = run_workspace_trial(&cfg).unwrap();

    // Workspace remains untouched while trial awaits review.
    assert_eq!(trial.state(), TrialState::PendingReview);
    assert_eq!(fs::read_to_string(ws.join("state.txt")).unwrap(), "before");
    assert!(ws.join("keep.txt").exists());
    assert!(!ws.join("created.txt").exists());

    let mut has_mod = false;
    let mut has_created = false;
    let mut has_deleted = false;
    for m in &trial.delta().fs_mutations {
        match m {
            FsMutation::Modified { capture, .. }
                if m.path() == std::path::Path::new("state.txt") =>
            {
                has_mod = true;
                assert_eq!(capture.original_size, 6);
                assert_eq!(capture.mutated_size, 5);
                assert!(capture.capture_complete);
                assert!(!capture.truncated);
                assert_ne!(capture.original_sha256, capture.mutated_sha256);
            }
            FsMutation::Created { .. } if m.path() == std::path::Path::new("created.txt") => {
                has_created = true;
            }
            FsMutation::Deleted { .. } if m.path() == std::path::Path::new("keep.txt") => {
                has_deleted = true;
            }
            _ => {}
        }
    }
    assert!(has_mod && has_created && has_deleted);

    trial.commit(CommitAuthorization::Normal).unwrap();
    assert_eq!(trial.state(), TrialState::Committed);
    assert_eq!(fs::read_to_string(ws.join("state.txt")).unwrap(), "after");
    assert_eq!(
        fs::read_to_string(ws.join("created.txt")).unwrap(),
        "created"
    );
    assert!(!ws.join("keep.txt").exists());
    assert!(find_active_journals(&ws).is_empty());

    // Rollback after commit is a safe no-op.
    assert!(trial.rollback().is_ok());

    // Separate rollback trial discards changes and blocks subsequent commit.
    let cfg_rb = TrialConfig::new(
        Some(ws.clone()),
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "printf discard > state.txt".into(),
        ],
    );
    let trial_rb = run_workspace_trial(&cfg_rb).unwrap();
    let scratch_path = trial_rb.scratch_dir().to_path_buf();
    trial_rb.rollback().unwrap();
    assert_eq!(trial_rb.state(), TrialState::RolledBack);
    assert_eq!(fs::read_to_string(ws.join("state.txt")).unwrap(), "after");
    assert!(!scratch_path.exists());
    assert!(matches!(
        trial_rb.commit(CommitAuthorization::Normal),
        Err(TrialError::InvalidState(_))
    ));
}

#[test]
fn drop_auto_rolls_back_pending_trial() {
    let dir = tempdir().unwrap();
    let ws = dir.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("state.txt"), "before").unwrap();

    let cfg = TrialConfig::new(
        Some(ws.clone()),
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "printf leaked > state.txt".into(),
        ],
    );
    let scratch_dir = {
        let trial = run_workspace_trial(&cfg).unwrap();
        trial.scratch_dir().to_path_buf()
    };
    assert!(!scratch_dir.exists());
    assert_eq!(fs::read_to_string(ws.join("state.txt")).unwrap(), "before");
}

#[test]
fn rejects_stale_and_concurrent_workspace_modifications() {
    let dir = tempdir().unwrap();
    let ws = dir.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("state.txt"), "before").unwrap();

    let t1 = Arc::new(
        run_workspace_trial(&TrialConfig::new(
            Some(ws.clone()),
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf first! > state.txt".into(),
            ],
        ))
        .unwrap(),
    );
    let t2 = Arc::new(
        run_workspace_trial(&TrialConfig::new(
            Some(ws.clone()),
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf second > state.txt".into(),
            ],
        ))
        .unwrap(),
    );

    let barrier = Arc::new(Barrier::new(2));
    let b1 = barrier.clone();
    let t1_c = t1.clone();
    let h1 = std::thread::spawn(move || {
        b1.wait();
        t1_c.commit(CommitAuthorization::Normal)
    });
    let b2 = barrier;
    let t2_c = t2;
    let h2 = std::thread::spawn(move || {
        b2.wait();
        t2_c.commit(CommitAuthorization::Normal)
    });

    let r1 = h1.join().unwrap();
    let r2 = h2.join().unwrap();
    let ok_count = [r1.is_ok(), r2.is_ok()].into_iter().filter(|&x| x).count();
    let conflict_count = [r1, r2]
        .into_iter()
        .filter(|r| matches!(r, Err(TrialError::WorkspaceConflict(_))))
        .count();
    assert_eq!(ok_count, 1);
    assert_eq!(conflict_count, 1);
    let final_val = fs::read_to_string(ws.join("state.txt")).unwrap();
    assert!(final_val == "first!" || final_val == "second");
}

#[test]
fn fault_injected_mid_commit_restores_and_supports_crash_recovery() {
    let dir = tempdir().unwrap();
    let ws = dir.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("a.txt"), "a0").unwrap();
    fs::write(ws.join("b.txt"), "b0").unwrap();
    fs::write(ws.join("c.txt"), "c0").unwrap();

    let cfg = TrialConfig::new(
        Some(ws.clone()),
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "printf a1 > a.txt; rm b.txt; printf c1 > c.txt; printf d1 > d.txt".into(),
        ],
    );
    let trial = run_workspace_trial(&cfg).unwrap();

    // Inject failure after 2 operations (a.txt + b.txt); automatic rollback must restore workspace.
    let mid_fail: CommitHook = Box::new(|stage| {
        if matches!(stage, CommitFaultStage::AfterMutation { index: 1 }) {
            Err("simulated disk full after b.txt".into())
        } else {
            Ok(())
        }
    });
    let err = trial
        .commit_with_hook(CommitAuthorization::Normal, Some(&mid_fail))
        .unwrap_err();
    assert!(matches!(
        err,
        TrialError::CommitFailed {
            recovery_needed: false,
            ..
        }
    ));
    assert_eq!(fs::read_to_string(ws.join("a.txt")).unwrap(), "a0");
    assert_eq!(fs::read_to_string(ws.join("b.txt")).unwrap(), "b0");
    assert_eq!(fs::read_to_string(ws.join("c.txt")).unwrap(), "c0");
    assert!(!ws.join("d.txt").exists());
    assert!(find_active_journals(&ws).is_empty());

    // Now simulate crash (commit fails AND restore fails) -> journal backups remain intact for recovery.
    let crash_fail: CommitHook = Box::new(|stage| match stage {
        CommitFaultStage::AfterMutation { index: 1 } => Err("power loss mid-commit".into()),
        CommitFaultStage::BeforeRestore => Err("process terminated before restore".into()),
        _ => Ok(()),
    });
    let journal_path = {
        let err2 = trial
            .commit_with_hook(CommitAuthorization::Normal, Some(&crash_fail))
            .unwrap_err();
        match err2 {
            TrialError::CommitFailed {
                recovery_needed: true,
                journal_path: Some(path),
                ..
            } => path,
            other => panic!("expected RecoveryNeeded error with journal path, got {other:?}"),
        }
    };
    assert_eq!(trial.state(), TrialState::RecoveryNeeded);
    assert!(journal_path.exists());
    // Dropping a handle in RecoveryNeeded must NOT delete preserved recovery backups.
    drop(trial);
    assert!(journal_path.exists());

    let recovered = recover_workspace_journals(&ws).unwrap();
    assert_eq!(recovered, 1);
    assert_eq!(fs::read_to_string(ws.join("a.txt")).unwrap(), "a0");
    assert_eq!(fs::read_to_string(ws.join("b.txt")).unwrap(), "b0");
    assert_eq!(fs::read_to_string(ws.join("c.txt")).unwrap(), "c0");
    assert!(!ws.join("d.txt").exists());
    assert!(find_active_journals(&ws).is_empty());
}

#[test]
fn reports_large_file_truncation_with_complete_digests_and_commits_full_bytes() {
    let dir = tempdir().unwrap();
    let ws = dir.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();

    let mut original = vec![b'A'; 16 * 1024];
    fs::write(ws.join("large.bin"), &original).unwrap();

    let mut cfg = TrialConfig::new(
        Some(ws.clone()),
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "python3 -c 'p=\"large.bin\"; d=bytearray(open(p,\"rb\").read()); d[12000]=90; open(p,\"wb\").write(d)' 2>/dev/null || dd if=/dev/zero of=large.bin bs=1 count=1 seek=12000 conv=notrunc 2>/dev/null".into(),
        ],
    );
    cfg.limits = ResourceLimits {
        max_capture_bytes: 1024,
        ..ResourceLimits::default()
    };

    let trial = run_workspace_trial(&cfg).unwrap();
    let mut found = false;
    for m in &trial.delta().fs_mutations {
        if let FsMutation::Modified {
            path,
            deltas,
            capture,
        } = m
            && path == std::path::Path::new("large.bin")
        {
            found = true;
            assert_eq!(capture.original_size, 16 * 1024);
            assert_eq!(capture.mutated_size, 16 * 1024);
            assert_eq!(capture.captured_original_bytes, 1024);
            assert_eq!(capture.captured_mutated_bytes, 1024);
            assert!(capture.truncated);
            assert!(!capture.capture_complete);
            assert_eq!(deltas[0].original, deltas[0].mutated);
            assert_ne!(capture.original_sha256, capture.mutated_sha256);
        }
    }
    assert!(found);

    trial.commit(CommitAuthorization::Normal).unwrap();
    let updated = fs::read(ws.join("large.bin")).unwrap();
    original[12000] = if updated[12000] == 90 { 90 } else { 0 };
    assert_eq!(updated.len(), 16 * 1024);
    assert_eq!(updated, original);
}

#[test]
fn timeout_and_bounded_stdio_and_unsupported_limits_enforced() {
    // Timeout terminates the child tree within bounded latency.
    let mut timeout_cfg = TrialConfig::new(
        None,
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "sleep 30 & echo started; wait".into(),
        ],
    );
    timeout_cfg.limits.timeout_ms = Some(150);
    let t0 = Instant::now();
    let res = run_workspace_trial(&timeout_cfg);
    assert!(matches!(res, Err(TrialError::Timeout { timeout_ms: 150 })));
    assert!(
        t0.elapsed().as_secs_f32() < 3.0,
        "timeout cleanup took {:?}",
        t0.elapsed()
    );

    // Bounded stdout marks truncation accurately.
    let mut cap_cfg = TrialConfig::new(
        None,
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "i=0; while [ $i -lt 500 ]; do printf 0123456789; i=$((i+1)); done".into(),
        ],
    );
    cap_cfg.limits.max_stdout_bytes = Some(128);
    let trial = run_workspace_trial(&cap_cfg).unwrap();
    assert_eq!(trial.delta().stdout.len(), 128);
    assert!(trial.delta().stdout_truncated);

    // Unsupported mandatory security level fails closed.
    let mut microvm_cfg =
        TrialConfig::new(None, vec!["/bin/sh".into(), "-c".into(), "true".into()]);
    microvm_cfg.minimum_security_level = SecurityLevel::Microvm;
    assert!(matches!(
        run_workspace_trial(&microvm_cfg),
        Err(TrialError::IsolationSetup(_))
    ));

    // Empty directory snapshot capture succeeds cleanly.
    let d = tempdir().unwrap();
    assert!(FsSnapshot::capture(d.path()).is_ok());
}

#[test]
fn commit_replaces_baseline_file_with_directory_and_recovers_on_fault() {
    let ws = tempdir().unwrap();
    fs::write(ws.path().join("a"), "before").unwrap();

    let cfg = TrialConfig::new(
        Some(ws.path().to_path_buf()),
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "rm a && mkdir a && printf after > a/b.txt".into(),
        ],
    );

    // Fault mid-commit after creating the replacement dir must cleanly restore file `a`.
    let trial_fault = run_workspace_trial(&cfg).unwrap();
    let hook: CommitHook = Box::new(|stage| {
        if matches!(stage, CommitFaultStage::BeforeCommitFinalize) {
            return Err("simulated finalize failure".into());
        }
        Ok(())
    });
    assert!(matches!(
        trial_fault.commit_with_hook(CommitAuthorization::Normal, Some(&hook)),
        Err(TrialError::CommitFailed {
            recovery_needed: false,
            ..
        })
    ));
    assert!(ws.path().join("a").is_file());
    assert_eq!(fs::read_to_string(ws.path().join("a")).unwrap(), "before");

    // Clean commit replaces file `a` with directory `a/b.txt`.
    let trial_ok = run_workspace_trial(&cfg).unwrap();
    trial_ok.commit(CommitAuthorization::Normal).unwrap();
    assert!(ws.path().join("a").is_dir());
    assert_eq!(
        fs::read_to_string(ws.path().join("a/b.txt")).unwrap(),
        "after"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_rejects_rootless_workspace_trial_config() {
    let mut cfg = TrialConfig::new(None, vec!["/bin/sh".into(), "-c".into(), "true".into()]);
    cfg.rootless = true;
    assert!(matches!(
        run_workspace_trial(&cfg),
        Err(TrialError::IsolationSetup(_))
    ));
}
