# dry-exec System Map

Navigable edit graph of `dry-exec`: load this catalog, pick one cluster or effect, then follow links to individual cards. Never slurp `objects/` in bulk.

## Walk rule

1. Check name collisions below and universes in [CONTEXT.md](CONTEXT.md).
2. For what moves when editing component X, open [effects/CONTEXT.md](effects/CONTEXT.md).
3. For a subsystem noun, open its cluster index under [objects/CONTEXT.md](objects/CONTEXT.md).
4. For an end-to-end flow, open [processes/CONTEXT.md](processes/CONTEXT.md).

## Name collisions (product language vs code)

| Term | Product / API usage | Actual code symbol & behavior |
|---|---|---|
| Decision | "Decision layer" (`DecisionReceipt`) | `evaluate()` (`Choice` + `Noul` scalar router) and optional `laya` `evaluate_with_neural()`, not a separate LLM call |
| Approval / `force` | `ApproveEscalated` (C) vs `force=True` (Python) | C/Rust core only overrides `Allowed + Escalate`; Python mock `Trial` allows `force=True` on `Violated`, while native `Trial` matches core |
| Memory limit | `memory_limit_bytes` in Python `Environment` | `tracked_memory_bytes` maps Linux pagemap scratch pages (ignored on macOS); `enforced_memory_limit_bytes` configures Linux cgroup v2 `memory.max` and fails closed when unavailable (macOS or un-delegated Linux) |
| Execution engine | Single trial runner vs legacy fallback | `dry_exec_core::trial::run_workspace_trial` is **live** for C + PyO3 `NativeTrial`; `execute_isolated_action` without `workspace_dir` is **leftover** for legacy non-workspace tests |

## Where things live

| Folder | Role | Entry |
|---|---|---|
| `_meta/` | Closed node types, clusters, universe rules | [schema.md](_meta/schema.md) |
| `_templates/` | Blank `object` and `process` templates | [object.md](_templates/object.md) |
| `_tools/` | Index generator and link checker | [links.py](_tools/links.py) |
| `objects/` | 4 noun clusters (`boundary`, `delta`, `trial`, `bindings`) | [objects/CONTEXT.md](objects/CONTEXT.md) |
| `processes/` | End-to-end verified control flows | [processes/CONTEXT.md](processes/CONTEXT.md) |
| `effects/` | Change-impact index across Rust, C, Python, CI | [effects/CONTEXT.md](effects/CONTEXT.md) |
