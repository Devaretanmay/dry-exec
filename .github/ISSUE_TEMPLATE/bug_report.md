---
name: Bug report
about: Create a report to help improve dry-exec kernel primitives or SDK
title: "[BUG]: "
labels: bug
assignees: ''

---

**Describe the Bug**
A clear and concise description of what the unexpected execution failure was.

**Execution Environment**
 - Host OS: [e.g. Ubuntu 24.04, macOS 15]
 - Kernel / Sandbox Info: [e.g. Linux 6.8 + Landlock ABI, macOS Seatbelt]
 - Interface Used: [Python SDK / `libdryexec` C99 / C++17]
 - Python / Compiler / Rust Version: [e.g. Python 3.12, clang 16, rustc 1.88+]
 - `dry-exec` Version: [e.g. 0.1.0]

**Control Flow & Reproduction**
Steps to reproduce the behavior:
1. Define `Environment` or `DryexecTrialOptions` boundaries: `...`
2. Dispatch `Action` or command: `...`
3. Execute via `DryExecClient` / `dryexec_trial_run`: `...`
4. See unexpected status/exception, commit recovery issue, or state delta discrepancy.

**Expected Behavior**
A clear and concise description of what state delta or execution boundary behavior was expected.

**Traceback / Diagnostic Logs**
```text
Paste tracebacks, SchemaViolationError / DryexecError details, or StateDelta receipts here.
```

**Additional Context**
Add any other context about seccomp interception, Seatbelt denials, namespace configuration, or C ABI options here.
