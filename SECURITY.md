# Trust Center

`dry-exec` is an execution boundary for exploring proposed agent actions. It reduces blast radius; it does not make arbitrary code trustworthy or replace production change control.

## Scope and assumptions

- Treat action payloads and command output as untrusted.
- Review returned `StateDelta` before committing durable changes.
- Run Linux kernel tests with the documented privileged harness.
- Keep secrets outside trial inputs and environment variables unless a specific test requires them.

## Isolation and threat model

### Prompt injection

Prompt injection can cause an agent to propose an unintended command, target, or endpoint. `dry-exec` validates the proposed action against the configured target and endpoint schema, then reports the resulting `StateDelta`. It does not determine whether the agent’s intent is legitimate. Application-level or human approval remains required for durable commit.

### Filesystem & secret access

- **Linux namespaces + Landlock**: `CLONE_NEWNS` marks mounts private (`MS_REC | MS_PRIVATE`), remounts host paths read-only, and mounts private `tmpfs` over the ephemeral root and sterile `/proc` over the host procfs (plus the trial copy when a workspace is bound). When `USERNS_LANDLOCK` is active, Landlock (ABI >= 3) enforces path-level write containment even against in-namespace remount attempts.
- **macOS Seatbelt**: Uses `(deny default)` with explicit denials for `$HOME/.ssh`, `$HOME/.aws`, `$HOME/.gnupg`, `$HOME/.docker`, `$HOME/.kube`, `$HOME/.config/gcloud`, and `$HOME/.netrc`, while allowing read-only execution of configured system/Python runtime paths and restricting writes strictly to validated temporary/trial subdirectories.

This reduces blast radius; it does not guarantee that every application-specific secret location is known. Do not mount secret stores into a trial unless required and reviewed.

### Process, IPC, UTS & syscall interception (`seccomp-bpf`)

- **Linux namespaces**: `CLONE_NEWPID` isolates process visibility; `CLONE_NEWIPC` and `CLONE_NEWUTS` isolate SysV IPC queues and hostnames.
- **Syscall interception**: The deterministic probe path evaluates system calls against an explicit allowlist and raises `SECCOMP_RET_TRAP` (`SIGSYS`), recording instruction pointer and syscall number. Arbitrary commands (`Action.payload["command"]`) run under a broader syscall surface; for those commands, the read-only mount namespace, Landlock (when enabled), and loopback network isolation serve as the enforcement boundary.

### Memory & state mutation tracking

Processes run against Copy-on-Write (`MAP_PRIVATE`) mappings and cloned/tmpfs scratch trees so durable storage is never modified during trial execution. Journaled multi-file workspace commits preserve `.dex_journal_*` recovery state if interrupted before completion.

### Escape vectors

Relevant escape classes include kernel vulnerabilities, namespace or Seatbelt profile errors, unsafe native FFI or malformed C ABI pointers/handles, device access, and dependency compromise. `libdryexec` validates `abi_version`, `struct_size`, reserved bytes, enum/boolean discriminants, and explicit commit authorizations at the C boundary, but callers must still uphold handle-lifetime and pointer validity invariants documented in `include/dryexec.h`. Keep host kernels, Python, Rust, and dependencies patched.

### Network leakage & transparent proxy

`CLONE_NEWNET` (Linux) and localhost-port-restricted Seatbelt rules (macOS) confine outbound traffic to the loopback proxy. Unregistered routes fail closed with `403 Forbidden` (or `400 Bad Request` for malformed/smuggled framing) and increment `schema_breaches`. HTTPS `CONNECT` tunneling terminates with an ephemeral per-host self-signed certificate; TLS clients must configure an isolated trust context if validating the test proxy certificate.

### Optional local decision model

The optional `laya` Rust feature performs inference from a local checkpoint directory supplied by the caller. `dry-exec` never downloads model weights implicitly, and deterministic refusals (`Blocked`/`Violated`) are never overridden by model output.

## Reporting Vulnerabilities

If you identify an escape vector, namespace leak, or memory-boundary defect:
1. **Do not open a public GitHub issue.**
2. Report full reproduction details, kernel version, and PoC script privately via [GitHub Security Advisories](https://github.com/Devaretanmay/dry-exec/security/advisories/new).
3. Allow up to 48 hours for an initial triage and confirmation from the core maintainers.
4. Coordinated disclosure will occur following the release of a verified patch.
