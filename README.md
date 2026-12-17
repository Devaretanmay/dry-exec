<div align="center">

# dry-exec

**Deterministic ephemeral execution primitive for autonomous AI loops.**

Explore state mutations without consequences. Commit only what you approve.

[![PyPI](https://img.shields.io/pypi/v/dry-exec.svg)](https://pypi.org/project/dry-exec/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.88+-orange.svg)](https://www.rust-lang.org/)
[![Python](https://img.shields.io/badge/Python-3.11+-blue.svg)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS-green.svg)](#architecture-shared-trial-engine--dual-backend-core)
[![CI](https://github.com/Devaretanmay/dry-exec/actions/workflows/ci.yml/badge.svg)](https://github.com/Devaretanmay/dry-exec/actions/workflows/ci.yml)

</div>

---

## What is dry-exec?

One AI agent is a cool demo. Running 100 autonomous agents in production is a state-management nightmare:

- Commands modify host files before anyone reviews them.
- Migration scripts touch the wrong database table or lock schemas.
- External API calls leak real credentials, spam webhooks, or trigger real billing.
- Cleaning up failed agent attempts turns into an emergency pager rotation.

`dry-exec` gives every proposed action an ephemeral trial run. The action executes behind native OS boundaries (Linux namespaces or macOS Seatbelt + APFS copy-on-write). Both the Python SDK (`dry-exec`) and the zero-Python C/C++ library (`libdryexec`) share one Rust engine that captures every mutation—filesystem inodes, network calls, stdout, stderr, and exit codes—before anything touches your workspace.

The mental model: **`git diff` for runtime execution.**

### What it covers

| Production risk | Ephemeral trial outcome |
|---|---|
| Unreviewed filesystem writes | Isolated filesystem mutation list (inode diffing) |
| Failed commands hidden behind wrappers | Captured stdout, stderr, and real exit code |
| Live API calls during exploration | Schema-driven loopback mock proxy with zero outbound egress |
| Host mutations during dry-runs | Linux namespaces or macOS Seatbelt/APFS CoW boundaries |
| Autonomous decisions from raw text | Typed `StateDelta` receipt and $O(1)$ decision routing |
| Deferred execution escapes (.git/hooks, shell rc, .pth) | Categorical violation routing via deferred execution scanner |
| Real secret exfiltration during execution | Phantom token masking across stdout, stderr, network, and receipts |
| Uncontrolled tool side-effects | Self-contained MCP sandbox wrapper (`@sandboxed_mcp_tool`) |
| Unclean state recovery on failure | Journaled `Trial` lifecycle with recovery and rollback by default |

---

## Installation

### Python SDK

Install directly from PyPI (or lock to `dry-exec==0.1.0`):

```bash
pip install dry-exec
```

### Native C99 / C++17 library (`libdryexec`, zero Python required)

Build `libdryexec` (`target/release/libdryexec.{dylib,so,a}`) from source against `include/dryexec.h`:

```bash
cargo build --release -p dry-exec-c
```

Or download a tagged `libdryexec-{linux-x86_64,macos-arm64}.tar.gz` release archive containing `include/dryexec.h`, static/shared libraries, and a `pkg-config` (`dryexec.pc`) descriptor. Link dynamically with `-Iinclude -Ltarget/release -ldryexec`, or statically with `target/release/libdryexec.a -lpthread -ldl -lm` on Linux (add `-framework Security` on macOS).

---

## Quickstart

### 1. The 3-line autonomous agent loop

Let an autonomous agent propose actions, dry-run them ephemerally, evaluate state deltas, and self-correct if a boundary is violated:

```python
import asyncio
from dry_exec import Agent

async def main():
    agent = Agent(
        task="Clean up old temp files and migrate user records",
        workspace_dir="./my_project",
    )
    result = await agent.run()

    print(f"Success: {result.success}, Trials: {result.trials_conducted}, Committed: {result.committed}")

asyncio.run(main())
```

`result.committed` is `True` only when the Agent was constructed with `workspace_dir="..."` and the captured delta was actually applied to that workspace. Without a workspace the loop is a dry run, so `committed` stays `False` even when the decision routes to auto-commit.

<br>

### 2. Direct ephemeral client execution

Run an isolated trial, inspect the exact `StateDelta` receipt, and review decisions before approving state mutations:

```python
import asyncio
from dry_exec import Action, DryExecClient, Environment

async def main():
    client = DryExecClient()
    env = Environment(name="sandbox", allowed_mutation_targets={"*"})
    action = Action(
        action_id="act_001",
        target_resource="shell_command",
        mutation_type="execute",
        payload={"command": ["/bin/sh", "-c", "echo hello > test.txt"]},
    )

    delta = await client.execute_ephemeral_action(env, action)
    print(f"Decision: {delta.decision.choice}, Risk: {delta.decision.risk_score}")
    print(f"Filesystem mutations: {delta.fs_mutations}")

asyncio.run(main())
```

Commands execute with their working directory set to the ephemeral root (or workspace copy when attached). Absolute paths outside permitted roots are read-only inside the Linux mount namespace; when `SecurityLevel.USERNS_LANDLOCK` is requested, Landlock (ABI >= 3) enforces path-level write containment even against in-namespace remounts (older ABIs fail closed).

<br>

### 3. The `@dry_exec.dry_run` decorator

Wrap any Python function to run inside an ephemeral kernel sandbox. Returns the computed `StateDelta`:

```python
import dry_exec

@dry_exec.dry_run
def update_balance(account_id: str, amount: int):
    # Self-contained: the function is serialized and executed in the isolated child process.
    with open("/tmp/dry_exec_ephemeral/balance_receipt.txt", "w") as receipt:
        receipt.write(f"{account_id}:{amount}")

delta = update_balance("acc_101", 500)
print(f"{delta.total_bytes_mutated} bytes mutated in {delta.duration_nanos}ns")
```

The decorator serializes the function and its arguments; helpers, globals, and database handles from the parent process are not available inside the boundary. Use `Action.payload["command"]` for arbitrary commands; other payload keys remain schema metadata.

Or execute arbitrary commands directly via functional `dry_exec.run()`:

```python
delta = dry_exec.run("python seed_data.py")
```

To apply the captured filesystem delta to a durable target, pass an explicit workspace. The
callable or command is never replayed on the host:

```python
delta = dry_exec.run("python seed_data.py", commit=True, workspace_dir="./my_project")
```

`commit=True` without `workspace_dir` raises `ValueError` rather than defaulting to the process
working directory.

<br>

### 4. Journaled Trials: commit or rollback

Test modifications against a target workspace directory. If approved, a persistent transaction journal tracks backups and commits changes with recovery if an error interrupts application. A multi-file commit is not a single filesystem-atomic transaction across the entire tree; keep the workspace free of concurrent writers during commit. Otherwise, the scratch workspace is discarded:

```python
import asyncio
from dry_exec import Action, Choice, DryExecClient, Environment

async def main():
    client = DryExecClient()
    env = Environment()
    action = Action(
        action_id="act_migrate",
        target_resource="app_code",
        mutation_type="execute",
        payload={"command": ["/bin/sh", "-c", "echo 'v2' > config.txt"]},
    )

    async with client.trial(env, action, workspace_dir="./my_project") as trial:
        print(f"Decision: {trial.decision.choice}, Hazards: {trial.delta.deferred_execution_hazards}")
        if trial.decision.choice == Choice.ALLOWED:
            await trial.commit()  # Applies journaled mutations to ./my_project
        # If uncommitted upon context exit, trial automatically rolls back

asyncio.run(main())
```

<br>

### 5. Declared isolation strength

`Environment.minimum_security_level` defaults to `SecurityLevel.PROCESS` (Linux namespaces +
seccomp, macOS Seatbelt). Requesting a stronger level than the current backend provides fails
closed with `IsolationSetupError`; it never silently degrades.

```python
from dry_exec import Environment, SecurityLevel

# Succeeds on Linux kernels with unprivileged userns + Landlock ABI >= 3;
# raises IsolationSetupError on macOS or kernels lacking those capabilities.
env = Environment(minimum_security_level=SecurityLevel.USERNS_LANDLOCK)
```

On macOS, network access is limited to the registered loopback proxy port. Without a proxy,
the action receives no network allowance. Other local services remain outside the boundary.

Network routes registered with an absolute URL also establish a host allowlist. `CONNECT` and
plain HTTP requests to any other host are refused with `403` and counted as schema breaches.

<br>

### 6. Sandboxed MCP tools (Model Context Protocol)

Execute Model Context Protocol tools and agent tool functions inside kernel-level isolation (always awaiting the returned `SandboxedToolResult`, and applying commits only when `workspace_dir` is provided):

```python
import asyncio
from dry_exec import sandboxed_mcp_tool, SandboxedToolResult

@sandboxed_mcp_tool(workspace_dir="./my_project", auto_commit=True)
async def execute_query(sql: str) -> str:
    # Runs inside isolated boundary; persistent hook mutations trigger categorical escalation
    return "Query executed successfully"

async def main():
    res: SandboxedToolResult = await execute_query("SELECT 1")
    print(f"Tool output: {res.result}, Committed: {res.committed}")

asyncio.run(main())
```

---

## Architecture: shared trial engine & dual-backend core

`dry-exec` routes both Python SDK (`DryExecClient`) and zero-Python C/C++ consumers (`libdryexec`) through one shared Rust engine (`dry-exec-core::trial`). Decision routing is sub-millisecond; end-to-end latency is dominated by the executed action:

```
  Applications: Python (@dry_run / Agent / MCP)  │  C / C++17 (libdryexec · dryexec.h)
                        │ PyO3 FFI (GIL detached)│  C ABI (struct_size + explicit approval)
                        └───────────┬────────────┴─────────────┘
                                    ▼
                        dry-exec-core (Shared Rust Engine)
        ┌───────────────────────────┴───────────────────────────┐
        ▼                                                       ▼
  Linux Backend                                           macOS Backend
  • Namespaces (PID, NET, MNT, IPC, UTS)                 • Apple Seatbelt (sandbox_init)
  • Read-only host remount + sterile /proc (+ Landlock)  • APFS Copy-on-Write (clonefile)
  • seccomp-BPF TRAP filter & /proc/[pid]/pagemap        • kqueue wait + loopback proxy
        └───────────────────────────┬───────────────────────────┘
                                    ▼
             StateDelta { memory, fs, network, stdio, decision } + Journal
```

## Feature map & trial lifecycle

| Feature | Entry point | Failure behavior | Verification |
|---|---|---|---|
| Decorator / Functional dry-run | `@dry_exec.dry_run`, `dry_exec.run` | Halts with `DecisionEscalationError`; `commit=True` requires `workspace_dir` | `tests/test_decision.py` |
| Ephemeral isolated action | `DryExecClient.execute_ephemeral_action` | Fails closed on schema breach, unsupported security level, or seccomp trap | `tests/test_sdk.py`, `tests/test_real_execution.py`, `tests/test_macos_real_execution.py` |
| Journaled workspace trials | `DryExecClient.trial`, `dryexec_trial_run` / `commit` / `rollback` | Rejects stale workspace conflicts; preserves `.dex_journal_*` for crash recovery | `tests/test_cross_language_parity.py`, `tests/c/test_libdryexec.c`, `trial_engine_tests.rs` |
| Sandboxed MCP tools | `@sandboxed_mcp_tool`, `sandboxed_mcp_call` | Rejects non-literal arguments (`NonLiteralArgumentError`) and rolls back on escalation | `tests/test_trial_and_mcp.py`, `tests/test_release_regressions.py` |
| Autonomous self-correcting loop | `Agent.run` | Re-prompts on schema/syscall bounds; raises on unrecoverable escalation or missing `openai` pkg | `tests/test_examples.py`, `tests/test_decision.py` |

```mermaid
stateDiagram-v2
    [*] --> Running: start trial
    Running --> Failed: timeout / isolation or runtime error
    Running --> PendingReview: child exited + delta captured
    PendingReview --> Committing: commit(Normal | ApproveEscalated)
    PendingReview --> RolledBack: rollback / Drop
    Committing --> Committed: journal cleaned
    Committing --> RecoveryNeeded: commit or restore error (journal preserved)
    RecoveryNeeded --> RolledBack: recover_workspace_journals
    Committed --> RolledBack: no-op
```

---

## Features

- **3-line agent loop**: Propose → dry-run → evaluate → self-correct → commit.
- **`@dry_exec.dry_run` decorator**: Ephemeral isolated execution for Python functions.
- **Kernel-level Linux isolation**: Linux namespaces (PID, NET, MNT, IPC, UTS) with seccomp-BPF filtering and optional Landlock write containment.
- **Native macOS support**: Kernel-level Seatbelt MAC sandboxing and APFS `clonefile` hardware CoW.
- **$O(P_{\text{dirty}})$ state diffing**: Soft-dirty pagemap tracking with single-pass bounded byte-delta inspection.
- **Transparent network proxy**: Schema-driven mock responses with zero external egress.
- **Deterministic System-One decision engine**: $O(1)$ scalar projection routing safe actions with sub-millisecond evaluation.

### Optional local System-One scorer

`dry-exec-core` includes an opt-in `laya` feature for local Laya inference through the published
Rust `laya-rs` runtime. The feature loads a checkpoint from a caller-provided local directory;
it never downloads weights implicitly. Deterministic boundary decisions remain first: blocked or
violated actions do not invoke Laya, while allowed actions may blend deterministic risk (40%) with
the local model score (60%). If checkpoint loading fails, callers can retain deterministic-only
routing.

```bash
cargo check -p dry-exec-core --features laya
```

---

## Production patterns

- [Safe database migrations](docs/patterns/safe-db-migrations.md): Test schema migrations against an ephemeral boundary before applying changes to durable storage.
- [Preventing API leakage](docs/patterns/preventing-api-leakage.md): Intercept external API calls with deterministic mock responses and detect unapproved outbound requests.

---

## Examples

| Example | Description |
|---|---|
| [`quickstart.py`](examples/getting_started/quickstart.py) | 3-line setup with `@dry_exec.dry_run` |
| [`native_agent.py`](examples/getting_started/native_agent.py) | 3-line self-correcting agent loop |
| [`type_safe_db_migration.py`](examples/type_safe_db_migration.py) | Database migration recovering from schema boundary rejections |
| [`api_payment_exploration.py`](examples/api_payment_exploration.py) | Payment API exploration with mock interception |
| [`langchain_tool.py`](examples/integrations/langchain_tool.py) | LangChain tool wrapper |

### Native C99 / C++17 embedding (`libdryexec`)

Build `libdryexec` (`target/release/libdryexec.{dylib,so,a}`) with zero Python dependency and link against [`include/dryexec.h`](include/dryexec.h) *(C ABI marked experimental prior to v1.0)*:

```c
#include "dryexec.h"

DryexecTrialOptions opts;
dryexec_trial_options_init(&opts, sizeof(opts));
const char *argv[] = {"/bin/sh", "-c", "printf after > state.txt; rm keep.txt"};
opts.workspace_dir = "./my_project";
opts.argv = argv;
opts.argc = 3;

DryexecTrial *trial = NULL;
DryexecError *err = NULL;
if (dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK) {
    /* Inspect diffs while ./my_project stays untouched, then decide */
    dryexec_trial_commit(trial, DRYEXEC_COMMIT_AUTHORIZATION_NORMAL, &err);
    dryexec_trial_free(trial);
} else {
    /* Inspect dryexec_error_code(err) / dryexec_error_message(err) */
    dryexec_error_free(err);
}
```

Key C ABI contracts documented in [`include/dryexec.h`](include/dryexec.h) and demonstrated end-to-end in [`examples/c/workspace_trial.c`](examples/c/workspace_trial.c):
- **Versioning & sizing**: Always initialize `DryexecTrialOptions` via `dryexec_trial_options_init(&opts, sizeof(opts))` and zero-initialize `DryexecMockEndpoint` with `struct_size = sizeof(DryexecMockEndpoint)`.
- **Explicit commit authorization**: `DRYEXEC_COMMIT_AUTHORIZATION_NORMAL` (`0`) commits auto-approved `Allowed` trials; `DRYEXEC_COMMIT_AUTHORIZATION_APPROVE_ESCALATED` (`1`) approves escalated `Allowed` trials. `Blocked`, `Violated`, missing receipts, and stale workspace conflicts are refused.
- **Mock proxy routes & limits**: Pass `DryexecMockEndpoint` arrays via `opts.mock_endpoints` and configure `timeout_ms`, `max_stdout_bytes`, `max_stderr_bytes`, and `max_capture_bytes`.
- **Ownership, rollback & crash recovery**: Release handles with `dryexec_trial_free`, `dryexec_error_free`, and `dryexec_string_free`. Freeing a `PendingReview` handle rolls back scratch state automatically; run `dryexec_recover_workspace_journals` to recover interrupted `.dex_journal_*` state. Synchronize read inspection getters against `dryexec_trial_free`.

Verify both C99 (dynamic + static) and C++17 integration cleanly:

```bash
./scripts/test-c.sh
```

---

## Verification

### Native local verification (Linux and macOS)

Run the local test harness directly on your machine (zero Docker required):

```bash
./scripts/test.sh
```

### Containerized Linux verification (cross-platform)

To test the complete Linux kernel primitive suite inside Docker:

```bash
./docker/build.sh
docker run --rm --privileged dry-exec-test-harness
```

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, architectural terminology, and guidelines.

## License

[MIT](LICENSE)
