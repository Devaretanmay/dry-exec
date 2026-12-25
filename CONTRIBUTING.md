# Contributing to dry-exec

Thanks for your interest in contributing to `dry-exec`! We love contributions that make our ephemeral execution primitive and deterministic state delta engine faster, safer, and simpler to run.

## Architectural mental model

`dry-exec` is a kernel-level execution engine for autonomous AI agents and embedded C/C++ hosts. Both `libdryexec` (`crates/dry-exec-c`) and the Python SDK (`python/dry_exec` + `crates/dry-exec-pyo3`) share `dry-exec-core`, giving each proposed action an isolated trial and returning a structured `StateDelta` receipt before anything commits to a durable workspace:
1. **Linux namespace isolation**: Strict separation across PID, NET, MOUNT, IPC, and UTS namespaces with optional Landlock write containment.
2. **macOS Seatbelt sandboxing**: Kernel-level mandatory access control (MAC) combined with APFS copy-on-write `clonefile` snapshots and `kqueue` monitoring.
3. **Deterministic state deltas**: $O(P_{\text{dirty}})$ memory page-table diffing via kernel soft-dirty tracking and bounded single-pass `O_NOFOLLOW` filesystem diffs.
4. **Transparent proxy interception**: Ephemeral loopback proxy serving deterministic mock responses for registered routes and recording schema breaches for unregistered routes.
5. **Shared trial engine, C99 ABI & PyO3 FFI**: Journaled commit/recovery and conflict detection in `dry-exec-core::trial`, zero-Python C99/C++17 bindings (`libdryexec` + `cbindgen`-synced `include/dryexec.h`), and a type-safe Pydantic V2 Python SDK with `py.detach` GIL release.

## Architectural terminology

To keep engineering precision high and avoid ambiguous abstractions, all code, documentation, pull requests, and commit messages should stick to systems and kernel terminology:
- Recommended terms: `deterministic`, `ephemeral`, `isolated`, `state-mutation`, `boundary`, `control flow`, `primitive`, `execution layer`, `namespace`, `syscall interception`, `state delta`, `type-safe`, `transparent proxy`, and `autonomous execution loop`.

## Development setup

### Prerequisites
- **Operating system**:
  - **macOS**: 11.0+ with Apple Silicon or Intel (runs natively with Seatbelt and APFS).
  - **Linux**: Landlock ABI 3 or newer, namespaces, and soft-dirty pagemap (`/proc/[pid]/pagemap`).
- **Rust toolchain**: 1.88+ (`cargo`, `rustfmt`, `clippy`, Edition 2024), as required by the workspace manifests.
- **Python**: 3.11+ with `venv`, `pip`, and `maturin` (`>=1.8`).
- **C/C++ verification** (optional): `cc`, `c++`, and `cbindgen` for `./scripts/test-c.sh` and header consistency checks.
- **Docker** (optional): For running the Linux containerized verification matrix across platforms.

### Local workflow

1. Clone the repository:
   ```bash
   git clone https://github.com/Devaretanmay/dry-exec.git
   cd dry-exec
   ```

2. Run developer setup and linting:
   ```bash
   ./scripts/lint.sh
   ```

3. Build the core and Python extension:
   ```bash
   ./scripts/build.sh
   ```

4. Run the verification test suites (Rust, Python, and C99/C++17 `libdryexec`):
   ```bash
   ./scripts/test.sh
   ```

5. (Optional) Run the complete Linux container verification suite:
   ```bash
   ./docker/build.sh
   docker run --rm --privileged dry-exec-test-harness
   ```

6. (Optional) Install local pre-commit hooks:
   ```bash
   pre-commit install
   ```

## Pull request guidelines

CI runs Python lint/types, Linux Rust/shell lint, Linux execution tests, and
macOS lint/execution tests. The execution jobs also verify the C/C++ interface.
The Docker harness build runs when `docker/`, `tests/container/`, `.dockerignore`,
or its workflow and release workflow change, and always runs for release verification.
CI uses `./scripts/lint.sh --skip-cargo-check` because Clippy already checks
compilation. The default local command still includes `cargo check`.
Header consistency remains in repository lint and both standalone C checks so
each C verification command can run independently.

1. **Deterministic verification**: Every pull request must pass the automated CI workflows (`ci.yml`, `lint.yml`), including strict C99/C++17 compilation and `cbindgen` header sync.
2. **Clean test teardown**: All tests mutating disk, sockets, or memory must clean up temporary resources (`tempfile::tempdir`, `tmp_path`, or explicit directory teardown) with no hardcoded shared `/tmp` state.
3. **Precision compliance**: Avoid vague non-technical abstractions; adhere strictly to kernel isolation and type-safe invariants.
4. **Conventional commits**: Format commit messages cleanly (e.g., `feat: implement seccomp trap handler`, `refactor: simplify pagemap byte decoding`).
