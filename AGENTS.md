# dry-exec

Ephemeral trial execution primitive and deterministic state delta engine across Linux namespaces/seccomp/Landlock, macOS Seatbelt/APFS, a shared Rust engine, a C99 library (`libdryexec`), and a Python SDK.

## Where things live

| Path | What it holds |
|---|---|
| `map/` | System map: noun cards (`objects/`), verb workflows (`processes/`), and change-impact index (`effects/`) |
| `crates/` | Rust workspace: `dry-exec-core` (engine), `dry-exec-c` (`libdryexec` C ABI), `dry-exec-pyo3` (`_dry_exec_ffi`) |
| `include/` | `cbindgen`-generated public header `dryexec.h` (checked for drift in CI) |
| `python/` | Python SDK (`dry_exec`: `DryExecClient`, `Trial`, `Agent`, `@dry_run`, `run()`, `sandboxed_mcp_tool`) |
| `tests/` | Python suites, C99 test harness (`tests/c/test_libdryexec.c`), and Linux container runner (`tests/container/`) |
| `examples/` | Python quickstarts, LangChain adapter, and C++17 example (`examples/c/workspace_trial.c`) |
| `docs/` | End-user pattern guides (`docs/patterns/`) |
| `scripts/`, `docker/` | Build, lint, C verification, and containerized Linux test runners |

## Route by task

| If you need to... | Go to | Check / gate |
|---|---|---|
| Understand a type, subsystem, or name collision | [map/AGENTS.md](map/AGENTS.md) | `python3 -I map/_tools/links.py .` |
| See what a code or ABI change will hit | [map/effects/CONTEXT.md](map/effects/CONTEXT.md) | Follow listed cards + cited sources |
| Set up locally, run builds/tests, or check terminology rules | [CONTRIBUTING.md](CONTRIBUTING.md) | `./scripts/lint.sh` & `./scripts/test.sh` |
| Inspect user-facing C99 or Python API usage | [README.md](README.md) | Matches `include/dryexec.h` & `python/dry_exec/__init__.py` |
| Change `crates/dry-exec-c` public ABI or options | [map/processes/abi-sync-and-ci.md](map/processes/abi-sync-and-ci.md) | `./scripts/test-c.sh` & `cbindgen` zero-diff |
| Evaluate security boundaries or report issues | [SECURITY.md](SECURITY.md) | Native fails closed when capabilities are absent |

## Core rules

- Source code is the source of truth; the System map (`map/`) cites `path:line` and never replaces source.
- Terminology and link checks run in [scripts/lint.sh](scripts/lint.sh); regenerate [include/dryexec.h](include/dryexec.h) via `cbindgen` after any C ABI change.
