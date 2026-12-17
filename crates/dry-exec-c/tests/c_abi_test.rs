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
    assert_eq!(
        dryexec_error_code(std::ptr::null()),
        DryexecStatus::InvalidArgument
    );

    let caps = dryexec_capabilities();
    assert_eq!(caps.abi_version, DRYEXEC_ABI_VERSION);
    assert!(caps.max_security_level as i32 >= DryexecSecurityLevel::Process as i32);

    assert_eq!(
        dryexec_trial_options_init(
            std::ptr::null_mut(),
            std::mem::size_of::<DryexecTrialOptions>()
        ),
        DryexecStatus::InvalidArgument
    );

    // Reject oversized / undersized init calls, accept legacy v1 prefix size
    let mut opts = std::mem::MaybeUninit::<DryexecTrialOptions>::uninit();
    assert_eq!(
        dryexec_trial_options_init(opts.as_mut_ptr(), 4),
        DryexecStatus::AbiMismatch
    );
    let min_v1_size =
        std::mem::offset_of!(DryexecTrialOptions, max_network_calls) + std::mem::size_of::<u64>();
    let mut legacy = std::mem::MaybeUninit::<DryexecTrialOptions>::zeroed();
    assert_eq!(
        dryexec_trial_options_init(legacy.as_mut_ptr(), min_v1_size),
        DryexecStatus::Ok
    );
    assert_eq!(
        unsafe { legacy.assume_init() }.struct_size as usize,
        min_v1_size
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

    // Verify Created-only size/mode semantics and SHA-256 NULL-pointer guard.
    let mut mod_idx = None;
    let mut crt_idx = None;
    for idx in 0..dryexec_trial_fs_mutation_count(trial) {
        match dryexec_trial_fs_mutation_kind(trial, idx) {
            DryexecFsMutationKind::Modified => mod_idx = Some(idx),
            DryexecFsMutationKind::Created => crt_idx = Some(idx),
            _ => {}
        }
    }
    let mod_idx = mod_idx.expect("modified entry");
    let crt_idx = crt_idx.expect("created entry");
    let mut sz = 999u64;
    assert!(!dryexec_trial_fs_mutation_size(trial, mod_idx, &mut sz));
    assert_eq!(sz, 0);
    assert!(dryexec_trial_fs_mutation_size(trial, crt_idx, &mut sz));
    assert_eq!(sz, 5);
    assert!(!dryexec_trial_fs_mutation_original_sha256(
        trial,
        mod_idx,
        std::ptr::null_mut()
    ));
    assert!(!dryexec_trial_fs_mutation_mutated_sha256(
        trial,
        mod_idx,
        std::ptr::null_mut()
    ));
    let mut orig_digest = [0u8; 32];
    let mut mut_digest = [0u8; 32];
    assert!(dryexec_trial_fs_mutation_original_sha256(
        trial,
        mod_idx,
        orig_digest.as_mut_ptr()
    ));
    assert!(dryexec_trial_fs_mutation_mutated_sha256(
        trial,
        mod_idx,
        mut_digest.as_mut_ptr()
    ));
    assert_ne!(orig_digest, mut_digest);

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

    // Invalid minimum_security_level discriminant, out_trial == NULL, empty workspace_dir,
    // NULL argv[0], NULL mock_endpoints with count > 0, NULL ep.body with len > 0, NULL rollback/recovery.
    unsafe {
        *(&raw mut opts.minimum_security_level as *mut u32) = 99;
    }
    assert_eq!(
        dryexec_trial_run(&opts, &mut trial, &mut err),
        DryexecStatus::InvalidArgument
    );
    dryexec_error_free(err);
    err = std::ptr::null_mut();
    opts.minimum_security_level = DryexecSecurityLevel::Process;

    assert_eq!(
        dryexec_trial_run(&opts, std::ptr::null_mut(), &mut err),
        DryexecStatus::InvalidArgument
    );
    dryexec_error_free(err);
    err = std::ptr::null_mut();

    let empty_ws = CString::new("").unwrap();
    opts.workspace_dir = empty_ws.as_ptr();
    assert_eq!(
        dryexec_trial_run(&opts, &mut trial, &mut err),
        DryexecStatus::InvalidArgument
    );
    dryexec_error_free(err);
    err = std::ptr::null_mut();
    opts.workspace_dir = std::ptr::null();

    let bad_argv: [*const c_char; 1] = [std::ptr::null()];
    opts.argv = bad_argv.as_ptr();
    opts.argc = 1;
    assert_eq!(
        dryexec_trial_run(&opts, &mut trial, &mut err),
        DryexecStatus::InvalidArgument
    );
    dryexec_error_free(err);
    err = std::ptr::null_mut();
    opts.argv = argv.as_ptr();
    opts.argc = argv.len();

    opts.mock_endpoint_count = 1;
    assert_eq!(
        dryexec_trial_run(&opts, &mut trial, &mut err),
        DryexecStatus::InvalidArgument
    );
    dryexec_error_free(err);
    err = std::ptr::null_mut();

    let null_body_ep = DryexecMockEndpoint {
        struct_size: std::mem::size_of::<DryexecMockEndpoint>() as u32,
        method: sh.as_ptr(),
        path: dash_c.as_ptr(),
        status_code: 200,
        body: std::ptr::null(),
        body_len: 8,
        content_type: std::ptr::null(),
        latency_ms: 0,
        jitter_ms: 0,
    };
    opts.mock_endpoints = &null_body_ep;
    assert_eq!(
        dryexec_trial_run(&opts, &mut trial, &mut err),
        DryexecStatus::InvalidArgument
    );
    dryexec_error_free(err);
    err = std::ptr::null_mut();

    assert_eq!(
        dryexec_trial_rollback(std::ptr::null_mut(), &mut err),
        DryexecStatus::InvalidArgument
    );
    dryexec_error_free(err);
    err = std::ptr::null_mut();

    assert_eq!(
        dryexec_recover_workspace_journals(std::ptr::null(), std::ptr::null_mut(), &mut err),
        DryexecStatus::InvalidArgument
    );
    dryexec_error_free(err);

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

#[test]
fn live_http_proxy_network_getters_and_schema_breaches() {
    let sh = CString::new("/bin/sh").unwrap();
    let dash_c = CString::new("-c").unwrap();
    // Prefer `/usr/bin/curl` (self-contained in `/usr/bin` on macOS/Ubuntu without Xcode shims);
    // fall back to `python3` in minimal containers without `curl`.
    let script = CString::new(concat!(
        "if [ -x /usr/bin/curl ]; then ",
        "code1=$(/usr/bin/curl -sS -o /dev/null -w '%{http_code}' -X POST ",
        "-H 'Content-Type: application/json' -d '{\"hello\":1}' http://example.com/v1/ping) && ",
        "[ \"$code1\" = 200 ] && ",
        "code2=$(/usr/bin/curl -sS -o /dev/null -w '%{http_code}' http://example.com/v1/missing) && ",
        "[ \"$code2\" = 400 ]; ",
        "else ",
        "python3 -c 'import urllib.request, urllib.error; ",
        "r1 = urllib.request.urlopen(urllib.request.Request(\"http://example.com/v1/ping\", data=b\"{\\\"hello\\\":1}\", method=\"POST\")); ",
        "assert r1.status == 200; ",
        "try:\n  urllib.request.urlopen(\"http://example.com/v1/missing\")\nexcept urllib.error.HTTPError as e:\n  assert e.code == 400'; ",
        "fi",
    ))
    .unwrap();
    let argv: [*const c_char; 3] = [sh.as_ptr(), dash_c.as_ptr(), script.as_ptr()];

    let m_method = CString::new("POST").unwrap();
    let m_path = CString::new("http://example.com/v1/ping").unwrap();
    let m_ctype = CString::new("application/json").unwrap();
    let m_body = br#"{"pong":true}"#;
    let ep = DryexecMockEndpoint {
        struct_size: std::mem::size_of::<DryexecMockEndpoint>() as u32,
        method: m_method.as_ptr(),
        path: m_path.as_ptr(),
        status_code: 200,
        body: m_body.as_ptr(),
        body_len: m_body.len(),
        content_type: m_ctype.as_ptr(),
        latency_ms: 0,
        jitter_ms: 0,
    };

    let mut opts = std::mem::MaybeUninit::<DryexecTrialOptions>::zeroed();
    assert_eq!(
        dryexec_trial_options_init(
            opts.as_mut_ptr(),
            std::mem::size_of::<DryexecTrialOptions>(),
        ),
        DryexecStatus::Ok
    );
    let mut opts = unsafe { opts.assume_init() };
    opts.argv = argv.as_ptr();
    opts.argc = argv.len();
    opts.mock_endpoints = &ep;
    opts.mock_endpoint_count = 1;

    let mut trial: *mut DryexecTrial = std::ptr::null_mut();
    let mut err: *mut DryexecError = std::ptr::null_mut();
    assert_eq!(
        dryexec_trial_run(&opts, &mut trial, &mut err),
        DryexecStatus::Ok
    );
    assert!(err.is_null());
    let mut err_len = 0usize;
    let err_ptr = dryexec_trial_stderr(trial, &mut err_len);
    let stderr_msg = if err_ptr.is_null() {
        String::new()
    } else {
        String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(err_ptr, err_len) })
            .into_owned()
    };
    assert_eq!(dryexec_trial_exit_code(trial), 0, "stderr={stderr_msg}");
    assert_eq!(dryexec_trial_network_count(trial), 2);
    assert_eq!(dryexec_trial_schema_breaches(trial), 1);

    let first_method = unsafe { CStr::from_ptr(dryexec_trial_network_method(trial, 0)) }
        .to_str()
        .unwrap();
    let first_url = unsafe { CStr::from_ptr(dryexec_trial_network_url(trial, 0)) }
        .to_str()
        .unwrap();
    assert_eq!(first_method, "POST");
    assert_eq!(first_url, "http://example.com/v1/ping");
    assert_eq!(dryexec_trial_network_response_status(trial, 0), 200);

    let mut req_len = 0usize;
    let req_ptr = dryexec_trial_network_request_body(trial, 0, &mut req_len);
    assert!(!req_ptr.is_null());
    let req_slice = unsafe { std::slice::from_raw_parts(req_ptr, req_len) };
    assert_eq!(req_slice, br#"{"hello":1}"#);

    let mut resp_len = 0usize;
    let resp_ptr = dryexec_trial_network_response_body(trial, 0, &mut resp_len);
    assert!(!resp_ptr.is_null());
    let resp_slice = unsafe { std::slice::from_raw_parts(resp_ptr, resp_len) };
    assert_eq!(resp_slice, m_body);

    let second_method = unsafe { CStr::from_ptr(dryexec_trial_network_method(trial, 1)) }
        .to_str()
        .unwrap();
    let second_url = unsafe { CStr::from_ptr(dryexec_trial_network_url(trial, 1)) }
        .to_str()
        .unwrap();
    assert_eq!(second_method, "GET");
    assert!(second_url.contains("/v1/missing"));
    assert_eq!(dryexec_trial_network_response_status(trial, 1), 400);

    // Invalid indices and NULL out_len must behave deterministically.
    assert!(dryexec_trial_network_method(trial, 2).is_null());
    assert!(dryexec_trial_network_url(trial, 2).is_null());
    assert_eq!(dryexec_trial_network_response_status(trial, 2), 0);
    assert!(dryexec_trial_network_request_body(trial, 2, &mut req_len).is_null());
    assert_eq!(req_len, 0);
    assert!(!dryexec_trial_network_request_body(trial, 0, std::ptr::null_mut()).is_null());
    assert!(dryexec_trial_network_response_body(trial, 2, &mut resp_len).is_null());
    assert_eq!(resp_len, 0);
    assert!(!dryexec_trial_network_response_body(trial, 0, std::ptr::null_mut()).is_null());

    dryexec_trial_free(trial);
}

#[cfg(target_os = "macos")]
#[test]
fn ffi_macos_rejects_rootless_option() {
    let sh = CString::new("/bin/sh").unwrap();
    let dash_c = CString::new("-c").unwrap();
    let true_c = CString::new("true").unwrap();
    let argv: [*const c_char; 3] = [sh.as_ptr(), dash_c.as_ptr(), true_c.as_ptr()];

    let mut opts = std::mem::MaybeUninit::<DryexecTrialOptions>::zeroed();
    assert_eq!(
        dryexec_trial_options_init(
            opts.as_mut_ptr(),
            std::mem::size_of::<DryexecTrialOptions>(),
        ),
        DryexecStatus::Ok
    );
    let mut opts = unsafe { opts.assume_init() };
    opts.argv = argv.as_ptr();
    opts.argc = argv.len();
    opts.rootless = true;

    let mut trial: *mut DryexecTrial = std::ptr::null_mut();
    let mut err: *mut DryexecError = std::ptr::null_mut();
    assert_eq!(
        dryexec_trial_run(&opts, &mut trial, &mut err),
        DryexecStatus::IsolationSetup
    );
    assert!(trial.is_null());
    assert_eq!(dryexec_error_code(err), DryexecStatus::IsolationSetup);
    dryexec_error_free(err);
}
