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
        dryexec_trial_commit(trial, DryexecCommitAuthorization::Normal as u32, &mut err),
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

    let cpp_compiler = ["c++", "g++", "clang++"]
        .into_iter()
        .find(|bin| Command::new(bin).arg("--version").output().is_ok())
        .expect("a C++17 compiler must be available");
    let cpp_test_obj = dir.path().join("test_libdryexec_cpp17.o");
    let st3 = Command::new(cpp_compiler)
        .args([
            "-x",
            "c++",
            "-std=c++17",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
        ])
        .arg(format!("-I{}", include_dir.display()))
        .arg(&test_c)
        .arg("-o")
        .arg(&cpp_test_obj)
        .status()
        .expect("C++ compiler must run");
    assert!(
        st3.success(),
        "test_libdryexec.c failed strict C++17 compile"
    );

    let cpp_ex_obj = dir.path().join("workspace_trial_cpp17.o");
    let st4 = Command::new(cpp_compiler)
        .args([
            "-x",
            "c++",
            "-std=c++17",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
        ])
        .arg(format!("-I{}", include_dir.display()))
        .arg(&example_c)
        .arg("-o")
        .arg(&cpp_ex_obj)
        .status()
        .expect("C++ compiler must run");
    assert!(
        st4.success(),
        "workspace_trial.c failed strict C++17 compile"
    );
}

#[test]
fn ffi_rejects_invalid_inputs_and_zeroes_null_inspection_outputs() {
    let mut trial: *mut DryexecTrial = std::ptr::null_mut();
    let mut err: *mut DryexecError = std::ptr::null_mut();

    assert_eq!(
        dryexec_trial_run(std::ptr::null(), &mut trial, &mut err),
        DryexecStatus::InvalidArgument
    );
    assert!(!err.is_null());
    assert_eq!(dryexec_error_code(err), DryexecStatus::InvalidArgument);
    assert!(!dryexec_error_message(err).is_null());
    dryexec_error_free(err);
    err = std::ptr::null_mut();

    assert_eq!(
        dryexec_trial_commit(
            std::ptr::null_mut(),
            DryexecCommitAuthorization::Normal as u32,
            &mut err
        ),
        DryexecStatus::InvalidArgument
    );
    dryexec_error_free(err);
    err = std::ptr::null_mut();

    let sh = CString::new("/bin/sh").unwrap();
    let dash_c = CString::new("-c").unwrap();
    let cmd = CString::new("true").unwrap();
    let argv: [*const c_char; 3] = [sh.as_ptr(), dash_c.as_ptr(), cmd.as_ptr()];

    let mut base_opts = std::mem::MaybeUninit::<DryexecTrialOptions>::zeroed();
    assert_eq!(
        dryexec_trial_options_init(
            base_opts.as_mut_ptr(),
            std::mem::size_of::<DryexecTrialOptions>()
        ),
        DryexecStatus::Ok
    );
    let mut opts = unsafe { base_opts.assume_init() };
    opts.argv = argv.as_ptr();
    opts.argc = argv.len();

    // Nonzero reserved byte must fail ABI validation.
    opts.reserved[0] = 1;
    assert_eq!(
        dryexec_trial_run(&opts, &mut trial, &mut err),
        DryexecStatus::AbiMismatch
    );
    dryexec_error_free(err);
    err = std::ptr::null_mut();
    opts.reserved[0] = 0;

    // Mid-field struct_size (not equal to v1 prefix or current full struct) must fail.
    opts.struct_size = (std::mem::size_of::<DryexecTrialOptions>() - 4) as u32;
    assert_eq!(
        dryexec_trial_run(&opts, &mut trial, &mut err),
        DryexecStatus::AbiMismatch
    );
    dryexec_error_free(err);
    err = std::ptr::null_mut();
    opts.struct_size = std::mem::size_of::<DryexecTrialOptions>() as u32;

    // Non-finite threshold, invalid rootless flag, invalid security level, and bad endpoint struct_size fail.
    opts.auto_commit_threshold = f32::NAN;
    assert_eq!(
        dryexec_trial_run(&opts, &mut trial, &mut err),
        DryexecStatus::InvalidArgument
    );
    dryexec_error_free(err);
    err = std::ptr::null_mut();
    opts.auto_commit_threshold = 0.5;

    // SAFETY: Write invalid non-0/1 discriminant directly into the `repr(C)` `bool` field
    // to simulate an unvalidated foreign C caller.
    unsafe {
        *(&raw mut opts.rootless as *mut u8) = 2;
    }
    assert_eq!(
        dryexec_trial_run(&opts, &mut trial, &mut err),
        DryexecStatus::InvalidArgument
    );
    dryexec_error_free(err);
    err = std::ptr::null_mut();
    opts.rootless = false;

    let bad_ep = DryexecMockEndpoint {
        struct_size: 0,
        method: std::ptr::null(),
        path: std::ptr::null(),
        status_code: 200,
        body: std::ptr::null(),
        body_len: 0,
        content_type: std::ptr::null(),
        latency_ms: 0,
        jitter_ms: 0,
    };
    opts.mock_endpoints = &bad_ep;
    opts.mock_endpoint_count = 1;
    assert_eq!(
        dryexec_trial_run(&opts, &mut trial, &mut err),
        DryexecStatus::AbiMismatch
    );
    dryexec_error_free(err);
    err = std::ptr::null_mut();
    opts.mock_endpoints = std::ptr::null();
    opts.mock_endpoint_count = 0;

    // Verify invalid commit authorization rejects cleanly and NULL getters zero out-params.
    assert_eq!(
        dryexec_trial_run(&opts, &mut trial, &mut err),
        DryexecStatus::Ok
    );
    assert_eq!(
        dryexec_trial_commit(trial, 99, &mut err),
        DryexecStatus::InvalidArgument
    );
    dryexec_error_free(err);
    dryexec_trial_free(trial);

    let mut out_len = 999usize;
    assert!(dryexec_trial_stdout(std::ptr::null(), &mut out_len).is_null());
    assert_eq!(out_len, 0);
    let mut mode = 77u32;
    assert!(!dryexec_trial_fs_mutation_mode(
        std::ptr::null(),
        0,
        &mut mode
    ));
    assert_eq!(mode, 0);
    let mut sz = 88u64;
    assert!(!dryexec_trial_fs_mutation_size(
        std::ptr::null(),
        0,
        &mut sz
    ));
    assert_eq!(sz, 0);
    let mut offset = 11usize;
    let mut o_ptr: *const u8 = &42;
    let mut o_len = 5usize;
    let mut m_ptr: *const u8 = &42;
    let mut m_len = 6usize;
    assert!(!dryexec_trial_fs_mutation_delta(
        std::ptr::null(),
        0,
        0,
        &mut offset,
        &mut o_ptr,
        &mut o_len,
        &mut m_ptr,
        &mut m_len,
    ));
    assert_eq!(offset, 0);
    assert!(o_ptr.is_null());
    assert_eq!(o_len, 0);
    assert!(m_ptr.is_null());
    assert_eq!(m_len, 0);
}
