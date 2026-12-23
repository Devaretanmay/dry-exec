# How to walk the dry-exec System Map

This map points into `crates/`, `include/`, `python/`, `tests/`, and `.github/`. Source code remains the single source of truth.

## Universes

| Universe | Meaning | Rule for editors |
|---|---|---|
| **live** | Shared engine in force (`dry_exec_core::trial`, `libdryexec`, PyO3 `NativeTrial`) | Implement new features and parity checks here |
| **leftover** | Non-workspace `execute_isolated_action` fallback + Python `Trial._apply_mutations_to_workspace` for mock `Trial(...)` tests | Preserve existing test contracts; do not expand for new features |
| **ghost** | Unwired or aspirational concepts | Do not implement against ghosts |

## Card rules

- Every card stays strictly scoped and cites `path:line` anchors against commit `4c529e2` (`2026-12-23`).
- Reverse consumers outside the repo tree (PyPI, crates.io, `libdryexec` release tarballs, agent pointers) live in [effects/CONTEXT.md](effects/CONTEXT.md#external-consumers-reverse-walk).

## Check

Run from repo root after any map edit:

```bash
python3 -I map/_tools/index.py map/objects/boundary map/objects/delta map/objects/trial map/objects/bindings map/processes
python3 -I map/_tools/links.py .
```
