"""dry-exec: Ephemeral execution primitive for deterministic state exploration."""

import asyncio
import functools
import inspect
import sys
import uuid
from collections.abc import Callable, Coroutine, Sequence
from pathlib import Path
from typing import Any, ParamSpec, overload

from dry_exec._callable import (
    build_execute_action,
    extract_callable_source,
    validate_literal_args,
    write_temp_script,
)
from dry_exec._callable import (
    exec_coro_safely as _exec_coro_safely,
)
from dry_exec.agent import Agent, AgentExecutionResult
from dry_exec.client import DryExecClient, Trial
from dry_exec.decision import (
    enforce_escalation,
    is_escalated,
    parse_decision,
)
from dry_exec.exceptions import (
    DecisionEscalationError,
    DryExecError,
    IsolationSetupError,
    SchemaViolationError,
    StateDeltaComputationError,
    SyscallBoundaryError,
)
from dry_exec.mcp import (
    SandboxedToolResult,
    sandboxed_mcp_call,
    sandboxed_mcp_tool,
)
from dry_exec.models import (
    ByteDelta,
    Choice,
    DecisionReceipt,
    FsMutation,
    InterceptedRequest,
    Noul,
    PageMutation,
    StateDelta,
)
from dry_exec.schemas import Action, Environment, MockResponse, SecurityLevel

_P = ParamSpec("_P")


def _callable_command(
    fn: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any]
) -> tuple[list[str], str]:
    """Create a short-lived Python worker script for isolated execution."""
    args_repr, kwargs_repr = validate_literal_args(args, kwargs)
    source = extract_callable_source(fn)
    invocation = f"{fn.__name__}(*{args_repr}, **{kwargs_repr})"
    if inspect.iscoroutinefunction(fn):
        invocation = f"asyncio.run({invocation})"
    script = f"import asyncio\n{source}\n\n{invocation}\n"
    path = write_temp_script(script, prefix="dry_exec_callable_")
    return [sys.executable, path], path


def _prepare_callable_action(
    fn: Callable[..., Any],
    target_name: str,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> tuple[Action, str]:
    command, script_path = _callable_command(fn, args, kwargs)
    action = build_execute_action(
        action_prefix="act",
        target_resource=target_name,
        command=command,
        args=args,
        kwargs=kwargs,
    )
    return action, script_path


async def _execute_with_workspace(
    client: "DryExecClient",
    environment: Environment,
    action: Action,
    workspace_dir: str | None,
    commit: bool,
    force: bool = False,
) -> StateDelta:
    """Execute against a workspace trial and apply the captured delta exactly once.

    A commit requires an explicit workspace target. The action never re-executes on the host;
    only the captured filesystem delta is applied through Trial's transactional journal.
    """
    if not commit and workspace_dir is None:
        delta = await client.execute_ephemeral_action(environment, action)
        enforce_escalation(delta.decision, force=force)
        return delta

    if workspace_dir is None:
        raise ValueError(
            "commit=True requires an explicit workspace_dir; refusing to apply mutations "
            "to the process working directory."
        )

    trial = await client.run_trial(
        environment,
        action,
        workspace_dir=workspace_dir,
    )
    try:
        enforce_escalation(trial.decision, force=force)
        if commit:
            await trial.commit(force=force)
        else:
            await trial.rollback()
    except BaseException:
        if not trial.is_committed and not trial.is_rolled_back:
            await trial.rollback()
        raise
    return trial.delta


@overload
def dry_run(
    func: Callable[_P, Coroutine[Any, Any, Any]],
    *,
    environment: Environment | None = None,
    allowed_targets: set[str] | None = None,
    memory_limit_bytes: int = 64 * 1024 * 1024,
    commit: bool = False,
    force: bool = False,
    workspace_dir: str | None = None,
    client: DryExecClient | None = None,
) -> Callable[_P, Coroutine[Any, Any, StateDelta]]: ...


@overload
def dry_run(
    func: Callable[_P, Any],
    *,
    environment: Environment | None = None,
    allowed_targets: set[str] | None = None,
    memory_limit_bytes: int = 64 * 1024 * 1024,
    commit: bool = False,
    force: bool = False,
    workspace_dir: str | None = None,
    client: DryExecClient | None = None,
) -> Callable[_P, StateDelta]: ...


@overload
def dry_run(
    func: None = None,
    *,
    environment: Environment | None = None,
    allowed_targets: set[str] | None = None,
    memory_limit_bytes: int = 64 * 1024 * 1024,
    commit: bool = False,
    force: bool = False,
    workspace_dir: str | None = None,
    client: DryExecClient | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]: ...


def dry_run(
    func: Callable[..., Any] | None = None,
    *,
    environment: Environment | None = None,
    allowed_targets: set[str] | None = None,
    memory_limit_bytes: int = 64 * 1024 * 1024,
    commit: bool = False,
    force: bool = False,
    workspace_dir: str | None = None,
    client: DryExecClient | None = None,
) -> Callable[..., Any]:
    """Decorator wrapping function execution within an ephemeral kernel isolation boundary.

    Returns the computed StateDelta showing exact byte/inode/network mutations.
    Host state remains untouched unless commit=True.
    """

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        target_name = getattr(fn, "__name__", "ephemeral_target")
        target_env = environment or Environment(
            name=f"sandbox_{target_name}",
            allowed_mutation_targets=(
                allowed_targets if allowed_targets is not None else {"*"}
            ),
            memory_limit_bytes=memory_limit_bytes,
        )
        exec_client = client or DryExecClient()

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> StateDelta:
                action, script_path = _prepare_callable_action(
                    fn, target_name, args, kwargs
                )
                try:
                    return await _execute_with_workspace(
                        exec_client,
                        target_env,
                        action,
                        workspace_dir,
                        commit,
                        force=force,
                    )
                finally:
                    await asyncio.to_thread(Path(script_path).unlink, missing_ok=True)

            return async_wrapper
        else:

            @functools.wraps(fn)
            def sync_wrapper(*args: Any, **kwargs: Any) -> StateDelta:
                action, script_path = _prepare_callable_action(
                    fn, target_name, args, kwargs
                )
                try:
                    return _exec_coro_safely(
                        _execute_with_workspace(
                            exec_client,
                            target_env,
                            action,
                            workspace_dir,
                            commit,
                            force=force,
                        )
                    )
                finally:
                    Path(script_path).unlink(missing_ok=True)

            return sync_wrapper

    if func is not None:
        return decorator(func)
    return decorator


@overload
def run(
    target: Callable[..., Coroutine[Any, Any, Any]],
    *args: Any,
    environment: Environment | None = None,
    commit: bool = False,
    force: bool = False,
    workspace_dir: str | None = None,
    client: DryExecClient | None = None,
    **kwargs: Any,
) -> Coroutine[Any, Any, StateDelta]: ...


@overload
def run(
    target: Callable[..., Any] | str | Sequence[str],
    *args: Any,
    environment: Environment | None = None,
    commit: bool = False,
    force: bool = False,
    workspace_dir: str | None = None,
    client: DryExecClient | None = None,
    **kwargs: Any,
) -> StateDelta: ...


def run(
    target: Callable[..., Any] | str | Sequence[str],
    *args: Any,
    environment: Environment | None = None,
    commit: bool = False,
    force: bool = False,
    workspace_dir: str | None = None,
    client: DryExecClient | None = None,
    **kwargs: Any,
) -> StateDelta | Coroutine[Any, Any, StateDelta]:
    """Executes a callable, shell command string, or argv sequence in an isolated boundary."""
    exec_client = client or DryExecClient()

    if isinstance(target, (bytes, bytearray)):
        raise TypeError("Command target must be str, Sequence[str], or callable")

    if isinstance(target, (str, Sequence)):
        command: str | list[str]
        if isinstance(target, str):
            if not target.strip():
                raise ValueError("Command string must not be empty")
            command = target
        else:
            command = [str(part) for part in target]
            if not command:
                raise ValueError("Command argv sequence must not be empty")
        target_env = environment or Environment(
            name="cli_ephemeral_sandbox",
            allowed_mutation_targets={"*"},
        )
        action = Action(
            action_id=f"act_cmd_{uuid.uuid4().hex[:6]}",
            target_resource="shell_command",
            mutation_type="execute",
            payload={"command": command},
        )
        return _exec_coro_safely(
            _execute_with_workspace(
                exec_client,
                target_env,
                action,
                workspace_dir,
                commit,
                force=force,
            )
        )
    elif callable(target):
        wrapper = dry_run(
            target,
            environment=environment,
            commit=commit,
            force=force,
            workspace_dir=workspace_dir,
            client=exec_client,
        )
        result: StateDelta | Coroutine[Any, Any, StateDelta] = wrapper(*args, **kwargs)
        return result
    else:
        raise TypeError(
            f"Expected callable, command string, or argv sequence, got {type(target).__name__}"
        )


__all__ = [
    "Action",
    "Agent",
    "AgentExecutionResult",
    "ByteDelta",
    "Choice",
    "DecisionEscalationError",
    "DecisionReceipt",
    "DryExecClient",
    "DryExecError",
    "Environment",
    "FsMutation",
    "InterceptedRequest",
    "IsolationSetupError",
    "MockResponse",
    "Noul",
    "PageMutation",
    "SandboxedToolResult",
    "SchemaViolationError",
    "SecurityLevel",
    "StateDelta",
    "StateDeltaComputationError",
    "SyscallBoundaryError",
    "Trial",
    "dry_run",
    "enforce_escalation",
    "is_escalated",
    "parse_decision",
    "run",
    "sandboxed_mcp_call",
    "sandboxed_mcp_tool",
]
