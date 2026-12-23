---
type: object
cluster: trial
universe: live
status: verified
verified_at: 2026-12-23
verified_commit: 4c529e2
entity: crates/dry-exec-core/src/decision/mod.rs
---

# Decision Receipt & Environment (`evaluate`, `DecisionReceipt`, `Environment`)

Computes deterministic `Choice` (`Allowed` | `Blocked` | `Violated`), continuous `Score` in `[0.0, 1.0]`, and `Noul` routing (`AutoCommit` | `Escalate`) from scalar delta metrics without inspecting unverified raw text.

## Why this shape

Separates categorical prohibitions (non-zero `schema_breaches`, deferred execution hazards, breached `max_mutated_bytes` / `max_network_calls` ceilings) from calibrated threshold risk (`auto_commit_threshold` = `0.5` default), while keeping non-zero exit codes out of `AutoCommit`.

## Shape

- `evaluate`, `NeuralScorer`, `evaluate_with_neural`: `crates/dry-exec-core/src/decision/mod.rs:48`, `117`, `123`
- `Choice`, `Score`, `Noul`, `DecisionReceipt`: `crates/dry-exec-core/src/decision/primitives.rs:5`, `29`, `63`, `83`
- `DeltaSummary`, `Environment`: `crates/dry-exec-core/src/decision/environment.rs:10`, `67`
- Optional `laya` feature local scorer (`LayaScorer`): `crates/dry-exec-core/src/decision/laya_scorer.rs`

Citations: `crates/dry-exec-core/src/decision/mod.rs:48-123`, `crates/dry-exec-core/src/decision/primitives.rs:5-83`

## Connected to

- **owns:** Escalation routing (`Noul::Escalate` vs `Noul::AutoCommit`)
- **owned-by:** [trial-config-and-handle](trial-config-and-handle.md) (`run_workspace_trial` calls `evaluate`)
- **joins:** [commit-and-journal](commit-and-journal.md) (`authorize_commit`), Python `decision.py` (`enforce_escalation`, `parse_decision`)
- **looks-like-but-is-not:** Python `schemas.Environment` (`python/dry_exec/schemas.py:85`, also holds `credential_masks` and `allowed_api_endpoints`)

## If you change this

- **Hits:** `DryexecChoice` & `DryexecNoul` (`crates/dry-exec-c/src/handles.rs:76`, `86`), Python `enforce_escalation` (`python/dry_exec/decision.py:32`), `crates/dry-exec-core/benches/decision_bench.rs`, `tests/test_decision.py`
- **Does not hit:** Platform isolation (`isolation/`)

## Surfaces

| Surface | Role |
|---|---|
| `dry-exec-core::trial::runner` | Produces `DecisionReceipt` at trial completion |
| `python/dry_exec/decision.py` | Projects `RawDecisionDict` onto `models.DecisionReceipt` without duplicating scoring |

## See

- Source: `crates/dry-exec-core/src/decision/mod.rs`
