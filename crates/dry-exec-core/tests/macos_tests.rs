//! macOS Seatbelt runtime confinement and proxy integration tests.
#![cfg(target_os = "macos")]

use dry_exec_core::delta::{MockResponse, NetworkMockSchema, TransparentProxy};
use dry_exec_core::isolation::{
    MacosCommandLimits, SeatbeltConfig, execute_macos_command_with_limits,
    validate_macos_writable_root,
};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use tempfile::tempdir;

#[test]
fn test_macos_seatbelt_blocks_outside_writes_at_runtime() {
    let outside = tempdir().expect("outside tempdir");
    let canary = outside.path().join("host_untouched.txt");
    fs::write(&canary, b"intact").expect("write canary");

    let scratch_root = tempdir().expect("scratch tempdir");
    let scratch = validate_macos_writable_root(scratch_root.path(), true).expect("valid root");
    let cfg = SeatbeltConfig {
        allowed_write_paths: vec![scratch.clone()],
        ..SeatbeltConfig::default()
    };
    let script = format!(
        "echo ok > inside.txt && echo pwn > '{}' 2>/dev/null; echo $?",
        canary.display()
    );
    let outcome = execute_macos_command_with_limits(
        &scratch,
        &cfg,
        &["/bin/sh".into(), "-c".into(), script],
        None,
        &MacosCommandLimits::default(),
    )
    .expect("seatbelt run");

    assert_eq!(
        fs::read_to_string(scratch.join("inside.txt")).unwrap(),
        "ok\n"
    );
    assert_eq!(fs::read_to_string(&canary).unwrap(), "intact");
    assert_ne!(String::from_utf8_lossy(&outcome.stdout).trim(), "0");
}

#[test]
fn test_macos_network_proxy_interception() {
    let mut schema = NetworkMockSchema::new();
    schema.register_endpoint(
        "GET",
        "/v1/health",
        MockResponse {
            status_code: 200,
            headers: [("Content-Type".into(), "application/json".into())].into(),
            body: b"{\"status\":\"ok\"}".to_vec(),
            ..MockResponse::default()
        },
    );

    let proxy = TransparentProxy::start(schema).expect("start proxy");
    let port = proxy.port();

    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to proxy");
    let req = b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    stream.write_all(req).expect("write request");

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).expect("read response");
    assert!(resp.starts_with(b"HTTP/1.1 200 OK"));

    let captured = proxy.drain_intercepted();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].method, "GET");
    assert_eq!(captured[0].url, "/v1/health");
}
