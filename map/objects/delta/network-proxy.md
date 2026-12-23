---
type: object
cluster: delta
universe: live
status: verified
verified_at: 2026-12-23
verified_commit: 4c529e2
entity: crates/dry-exec-core/src/delta/network.rs
---

# Transparent Mock Proxy (`TransparentProxy`, `NetworkMockSchema`)

Intercepts HTTP and HTTPS (`CONNECT`) egress over a loopback proxy (`HTTP_PROXY`/`HTTPS_PROXY`), returning deterministic `MockResponse` payloads with configurable latency/jitter and counting unregistered routes as schema breaches.

## Why this shape

Trials must never touch real external APIs or leak credentials while still letting commands/agents exercise API workflows; on Linux `bind_loopback_listener` runs inside `CLONE_NEWNET` and forwards its FD to the host via `SCM_RIGHTS`.

## Shape

- `MockResponse`, `NetworkMockSchema`, `NetworkBoundary`, `TransparentProxy`: `crates/dry-exec-core/src/delta/network.rs:18`, `44`, `109`, `120`
- `InterceptedRequest`: `crates/dry-exec-core/src/delta/types.rs:118`
- `compute_delay` (per-route `latency_ms` +/- `jitter_ms`): `crates/dry-exec-core/src/delta/network.rs:469`
- Framing checks: rejects `Transfer-Encoding`, truncated bodies, duplicate `Host` headers, and disallowed `Host` / absolute-URL hosts; caps TLS cert cache at 64 hosts and concurrency with `503` (`crates/dry-exec-core/src/delta/network.rs:393-398`, `675-702`)

Citations: `crates/dry-exec-core/src/delta/network.rs:18-120`

## Connected to

- **owns:** Ephemeral `rcgen`/`rustls` per-host `CONNECT` certificates and `schema_breaches` counter
- **owned-by:** `DeltaCoordinator` (`crates/dry-exec-core/src/delta/mod.rs:39`)
- **joins:** [linux-process-boundary](../boundary/linux-process-boundary.md) (`SCM_RIGHTS`), [macos-seatbelt-boundary](../boundary/macos-seatbelt-boundary.md) (loopback port rule), [decision-receipt](../trial/decision-receipt.md) (`schema_breaches` & `network_calls`)
- **looks-like-but-is-not:** Python `schemas.MockResponse` (`python/dry_exec/schemas.py:26`, marshaled into `PyMockEndpointTuple`)

## If you change this

- **Hits:** `DryexecMockEndpoint` (`crates/dry-exec-c/src/options.rs:73`), `PyMockEndpointTuple` (`crates/dry-exec-pyo3/src/lib.rs:273`), `live_http_proxy_network_getters_and_schema_breaches` (`crates/dry-exec-c/tests/c_abi_test.rs`)
- **Does not hit:** `FsSnapshot`, `TransactionJournal`

## Surfaces

| Surface | Role |
|---|---|
| `dry-exec-core::trial::runner` | Reserves port on Linux (`NetworkBoundary`) or starts proxy directly on macOS |
| `crates/dry-exec-c` & `crates/dry-exec-pyo3` | Marshal route tables into `NetworkMockSchema` |

## See

- Source: `crates/dry-exec-core/src/delta/network.rs`
