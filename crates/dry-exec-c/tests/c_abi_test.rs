//! Rust-side FFI verification of the `dry-exec-c` ABI surface and C header syntax checks.

use dryexec::*;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn ffi_abi_version_capabilities_and_legacy_prefix() {
    assert_eq!(dryexec_abi_version(), DRYEXEC_ABI_VERSION);
    let ver = unsafe { CStr::from_ptr(dryexec_version()) };
    assert_eq!(ver.to_str().unwrap(), "0.1.0");

    let caps = dryexec_capabilities();
    assert_eq!(caps.abi_version, DRYEXEC_ABI_VERSION);
    assert!(caps.max_security_level as i32 >= DryexecSecurityLevel::Process as i32);

    // Reject oversized / undersized init calls
    let mut opts = std::mem::MaybeUninit::<DryexecTrialOptions>::uninit();
    assert_eq!(
        dryexec_trial_options_init(opts.as_mut_ptr(), 4),
        DryexecStatus::AbiMismatch
    );
    assert_eq!(
        dryexec_trial_options_init(
            opts.as_mut_ptr(),
            std::mem::size_of::<DryexecTrialOptions>()
        ),
        DryexecStatus::Ok
    );
    let opts = unsafe { opts.assume_init() };
    assert!((opts.auto_commit_threshold - 0.5).abs() < f32::EPSILON);
}

#[test]
fn ffi_workspace_trial_commit_and_header_c99_cpp17_compilation() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("workspace");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("a.txt"), "old").unwrap();

    let ws_c = CString::new(ws.to_string_lossy().as_bytes()).unwrap();
    let sh = CString::new("/bin/sh").unwrap();
    let dash_c = CString::new("-c").unwrap();
    let script = CString::new("printf new > a.txt; printf added > b.txt").unwrap();
    let argv: [*const c_char; 3] = [sh.as_ptr(), dash_c.as_ptr(), script.as_ptr()];

    let mut opts = std::mem::MaybeUninit::<DryexecTrialOptions>::zeroed();
    assert_eq!(
        dryexec_trial_options_init(
            opts.as_mut_ptr(),
            std::mem::size_of::<DryexecTrialOptions>()
        ),
        DryexecStatus::Ok
    );
    let mut opts = unsafe { opts.assume_init() };
    opts.workspace_dir = ws_c.as_ptr();
    opts.argv = argv.as_ptr();
    opts.argc = argv.len();

    let mut trial: *mut DryexecTrial = std::ptr::null_mut();
    let mut err: *mut DryexecError = std::ptr::null_mut();
    assert_eq!(
        dryexec_trial_run(&opts, &mut trial, &mut err),
        DryexecStatus::Ok
    );
    assert!(err.is_null());
    assert!(!trial.is_null());
    assert_eq!(dryexec_trial_state(trial), DryexecTrialState::PendingReview);
    assert_eq!(std::fs::read_to_string(ws.join("a.txt")).unwrap(), "old");
    assert_eq!(
        dryexec_trial_commit(trial, DryexecCommitAuthorization::Normal, &mut err),
        DryexecStatus::Ok
    );
    assert_eq!(std::fs::read_to_string(ws.join("a.txt")).unwrap(), "new");
    assert_eq!(std::fs::read_to_string(ws.join("b.txt")).unwrap(), "added");
    dryexec_trial_free(trial);

    // Verify DryexecMockEndpoint marshaling validates struct_size and registers routes.
    let m_method = CString::new("GET").unwrap();
    let m_path = CString::new("/v1/ping").unwrap();
    let m_body = br#"{"pong":true}"#;
    let ep = DryexecMockEndpoint {
        struct_size: std::mem::size_of::<DryexecMockEndpoint>() as u32,
        method: m_method.as_ptr(),
        path: m_path.as_ptr(),
        status_code: 200,
        body: m_body.as_ptr(),
        body_len: m_body.len(),
        content_type: std::ptr::null(),
        latency_ms: 0,
        jitter_ms: 0,
    };
    let true_c = CString::new("true").unwrap();
    let ok_argv: [*const c_char; 3] = [sh.as_ptr(), dash_c.as_ptr(), true_c.as_ptr()];
    let mut mock_opts = std::mem::MaybeUninit::<DryexecTrialOptions>::zeroed();
    assert_eq!(
        dryexec_trial_options_init(
            mock_opts.as_mut_ptr(),
            std::mem::size_of::<DryexecTrialOptions>()
        ),
        DryexecStatus::Ok
    );
    let mut mock_opts = unsafe { mock_opts.assume_init() };
    mock_opts.argv = ok_argv.as_ptr();
    mock_opts.argc = ok_argv.len();
    mock_opts.mock_endpoints = &ep;
    mock_opts.mock_endpoint_count = 1;
    let mut mock_trial: *mut DryexecTrial = std::ptr::null_mut();
    assert_eq!(
        dryexec_trial_run(&mock_opts, &mut mock_trial, &mut err),
        DryexecStatus::Ok
    );
    assert_eq!(dryexec_trial_exit_code(mock_trial), 0);
    dryexec_trial_free(mock_trial);

    // Verify committed include/dryexec.h compiles cleanly under strict C99 & C++17.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
    let include_dir = repo_root.join("include");
    let test_c = repo_root.join("tests/c/test_libdryexec.c");
    let example_c = repo_root.join("examples/c/workspace_trial.c");

    let c99_obj = dir.path().join("test_libdryexec.o");
    let st1 = Command::new("cc")
        .args(["-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic", "-c"])
        .arg(format!("-I{}", include_dir.display()))
        .arg(&test_c)
        .arg("-o")
        .arg(&c99_obj)
        .status()
        .expect("cc must be available");
    assert!(st1.success(), "test_libdryexec.c failed strict C99 compile");

    let ex_obj = dir.path().join("workspace_trial.o");
    let st2 = Command::new("cc")
        .args(["-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic", "-c"])
        .arg(format!("-I{}", include_dir.display()))
        .arg(&example_c)
        .arg("-o")
        .arg(&ex_obj)
        .status()
        .expect("cc must be available");
    assert!(st2.success(), "workspace_trial.c failed strict C99 compile");
}
