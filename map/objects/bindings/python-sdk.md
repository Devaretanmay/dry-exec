---
type: object
cluster: bindings
universe: live
status: verified
verified_at: 2026-12-23
verified_commit: 4c529e2
entity: python/dry_exec/client.py
---

# Python SDK (`DryExecClient`, `Trial`, `Agent`, `@dry_run`, `run()`, MCP)

Provides the ergonomic async/sync Python API: Pydantic schemas, callable serialization, longest-first credential phantom-token masking, journaled `Trial` wrapper, autonomous `Agent` loop, and `@sandboxed_mcp_tool` decorator.

## Why this shape

Separates schema/credential hygiene in Python from kernel enforcement in Rust: synchronous Pydantic validation catches unauthorized targets before crossing FFI, while `Trial` delegates command trials to `NativeTrial` and shields cancellation until commit/rollback finishes.

## Shape

- Entry decorators & sync/async helpers (`dry_run`, `run`, `_callable_command`): `python/dry_exec/__init__.py:56`, `130`, `248`
- Client & trial facade (`DryExecClient`, `Trial`, `_sanitize_credentials`, `_wait_for_completion`): `python/dry_exec/client.py:50`, `139`, `154`, `439`
- Schemas, models, decision adapters, exceptions: `python/dry_exec/schemas.py:11-85`, `models.py:9-132`, `decision.py:15-32`, `exceptions.py:4-54`
- Callable AST/literal extraction & execution helpers: `python/dry_exec/_callable.py:19-119`
- Autonomous loop & MCP tool adapter: `python/dry_exec/agent.py:27`, `55`; `python/dry_exec/mcp.py:35`, `83`, `189`

Citations: `python/dry_exec/client.py:50-439`, `python/dry_exec/__init__.py:130-248`

## Connected to

- **owns:** Credential phantom-token scrubbing (`_sanitize_credentials`), callable source extraction, MCP script staging (`.dex_mcp_out_*`)
- **owned-by:** PyPI package `dry-exec` (`pyproject.toml`)
- **joins:** [pyo3-ffi-bridge](pyo3-ffi-bridge.md), [decision-receipt](../trial/decision-receipt.md)
- **looks-like-but-is-not:** Mock `Trial` in-Python writer (`Trial._apply_mutations_to_workspace`, **leftover** for unit tests without native FFI)

## If you change this

- **Hits:** `examples/`, `tests/test_*.py`, AST checks in `tests/test_architecture_and_contracts.py` (literal `getattr` enforcement on `client.py`), `mypy`, `ruff`
- **Does not hit:** `crates/dry-exec-c/`, `include/dryexec.h`

## Surfaces

| Surface | Role |
|---|---|
| `tests/test_trial_and_mcp.py`, `tests/test_decision.py`, `tests/test_cross_language_parity.py` | Verifies contracts, escalation, masking, and Rust/Python parity |
| `examples/` | End-user quickstart, DB migration, payment API, and LangChain demos |

## See

- Source: `python/dry_exec/client.py`
