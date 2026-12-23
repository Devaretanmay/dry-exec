---
type: process
status: verified
verified_at: 2026-12-23
verified_commit: 4c529e2
consumes:
  - ../objects/delta/network-proxy.md
  - ../objects/boundary/linux-process-boundary.md
  - ../objects/boundary/macos-seatbelt-boundary.md
produces:
  - ../objects/delta/state-delta-and-fs.md
---

# network-interception

Redirects sandboxed HTTP and HTTPS (`CONNECT`) traffic to an ephemeral loopback proxy that serves deterministic schema mocks and records every call and schema breach into `StateDelta`.

## Input -> Movement -> Output

Callers supply `MockResponse` routes keyed by `(METHOD, PATH_OR_URL)` via `DryexecMockEndpoint` or Python `Environment.allowed_api_endpoints`. The runner exports `HTTP_PROXY` / `HTTPS_PROXY` into the sandboxed child while Confining egress to that loopback port. Registered routes return their configured body, status, and latency/jitter simulation; unregistered routes or unauthorized TLS `CONNECT` hosts increment `schema_breaches` and return `400`/`403`.

## Why this shape

Prevents live outbound network access and credential leakage while allowing HTTP clients inside `CLONE_NEWNET` (via `SCM_RIGHTS` FD passing to the host control plane) or macOS Seatbelt to exercise realistic multi-step API calls.

## Steps

1. On Linux, child binds loopback in `CLONE_NEWNET` via `prepare_network_boundary` and passes the socket FD over `SCM_RIGHTS` to `recv_boundary_ready` (`crates/dry-exec-core/src/isolation/process.rs:239`, `301`); on macOS, `TransparentProxy::start` binds loopback before spawning (`runner.rs:250`).
2. `handle_connection` enforces HTTP framing checks (`Transfer-Encoding` rejection, `Content-Length` bounds, duplicate `Host` rejection, `Host` and absolute-URL host allowlist checks, 500ms socket timeout): `crates/dry-exec-core/src/delta/network.rs:393-398`, `675-702`.
3. `CONNECT` tunnels verify `schema.allows_host`, terminate TLS with cached self-signed certs (`rcgen` + `rustls`, capped at 64 entries), and dispatch inner HTTP requests to `serve_schema_response` (`network.rs:421`).
4. `DeltaCoordinator::finalize_delta` drains recorded `InterceptedRequest` items and `schema_breaches` into `StateDelta` (`crates/dry-exec-core/src/delta/mod.rs:200`).

## If you change this

- **Hits:** `live_http_proxy_network_getters_and_schema_breaches` (`crates/dry-exec-c/tests/c_abi_test.rs`), `test_real_command_*_proxy*` (`tests/test_real_execution.py`), `test_macos_proxy_applies_simulated_egress_latency` (`tests/test_macos_real_execution.py`)
- **Does not hit:** `TransactionJournal` commit/rollback (`trial/recovery.rs`)

## Surfaces

| Surface | Role |
|---|---|
| `DryexecMockEndpoint` (`crates/dry-exec-c/src/options.rs:73`) | C ABI route registration |
| `Environment.allowed_api_endpoints` (`python/dry_exec/schemas.py:85`) | Python SDK route registration |

## See

- Objects: [network-proxy](../objects/delta/network-proxy.md), [libdryexec-c-abi](../objects/bindings/libdryexec-c-abi.md)
- Source: `crates/dry-exec-core/src/delta/network.rs`
