"""Model Context Protocol (MCP) tool sandbox adapter.

Enables AI agents to execute MCP tools and arbitrary callable actions within an ephemeral
kernel-isolated boundary, returning deterministic state deltas, decision receipts, and
safe tool execution outputs.
"""

import asyncio
import functools
import json
import os
import stat
import sys
import tempfile
import uuid
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, overload

from pydantic import BaseModel, ConfigDict, Field

from dry_exec._callable import (
    NonLiteralArgumentError,
    build_execute_action,
    extract_callable_source,
    extract_command_from_mapping,
    validate_literal_args,
    write_temp_script,
)
from dry_exec.client import DryExecClient
from dry_exec.models import DecisionReceipt, StateDelta
from dry_exec.schemas import Environment


class SandboxedToolResult(BaseModel):
    """Result of an MCP tool invocation executed inside the ephemeral boundary."""

    model_config = ConfigDict(arbitrary_types_allowed=True, frozen=True)

    result: Any = Field(default=None, description="Return value from tool execution")
    delta: StateDelta = Field(
        description="Deterministic state delta captured during execution"
    )
    decision: DecisionReceipt | None = Field(
        default=None, description="System-One decision receipt"
    )
    committed: bool = Field(
        default=False, description="Whether mutations were committed to workspace"
    )


def _prepare_tool_script(
    fn: Callable[..., Any],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    result_file_name: str,
) -> str:
    """Serializes tool function into an isolated Python runner script."""
    args_repr, kwargs_repr = validate_literal_args(args, kwargs)
    cleaned_source = extract_callable_source(fn)

    return f"""import sys, json, asyncio, inspect, os
from pathlib import Path
{cleaned_source}

async def _dex_entry():
    if inspect.iscoroutinefunction({fn.__name__}):
        res = await {fn.__name__}(*{args_repr}, **{kwargs_repr})
    else:
        res = {fn.__name__}(*{args_repr}, **{kwargs_repr})
    try:
        data = json.dumps(res)
    except (TypeError, ValueError):
        data = json.dumps(str(res))
    with open({result_file_name!r}, "w") as f:
        f.write(data)

if __name__ == "__main__":
    asyncio.run(_dex_entry())
"""


async def sandboxed_mcp_call(
    tool_fn: Callable,
    *args: Any,
    environment: Environment | None = None,
    workspace_dir: str | None = None,
    auto_commit: bool = False,
    client: DryExecClient | None = None,
    **kwargs: Any,
) -> SandboxedToolResult:
    """Invokes a tool function inside an ephemeral trial boundary.

    The callable executes within the kernel boundary; all filesystem and network mutations
    are captured in the state delta. If `auto_commit` is True, mutations are applied to the
    target workspace only if the decision layer routes to auto-commit.
    """
    exec_client = client or DryExecClient()
    tool_name = getattr(tool_fn, "__name__", "mcp_tool")
    env = environment or Environment(name=f"mcp_{tool_name}")

    result_file_name = f".dex_mcp_out_{uuid.uuid4().hex[:8]}.json"
    command = None
    script_path = None

    try:
        script_content = _prepare_tool_script(tool_fn, args, kwargs, result_file_name)
        script_path = write_temp_script(
            script_content,
            prefix="dry_exec_mcp_",
            directory=tempfile.gettempdir(),
        )
        command = [sys.executable, script_path]
    except NonLiteralArgumentError:
        raise
    except (TypeError, OSError) as error:
        # Built-in or C-extension functions lack inspectable Python source.
        command = extract_command_from_mapping(kwargs)
        if command is None:
            raise TypeError(
                "Tool source is unavailable; supply an explicit command"
            ) from error

    action = build_execute_action(
        action_prefix="mcp_act",
        target_resource=tool_name,
        command=command,
        args=args,
        kwargs=kwargs,
        extra_payload={"tool": tool_name},
    )

    trial = None
    try:
        trial = await exec_client.run_trial(
            environment=env,
            action=action,
            workspace_dir=workspace_dir,
        )

        result = None
        if trial.scratch_dir:
            res_path = Path(trial.scratch_dir) / result_file_name
            # Open without following links or blocking on tool-created FIFOs, then check the
            # opened inode so a background tool cannot race a separate pathname check.
            try:
                result_fd = os.open(
                    res_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                )
            except FileNotFoundError:
                result_fd = None
            if result_fd is not None:
                with os.fdopen(result_fd, "r") as handle:
                    if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                        raise ValueError("Tool result must be a regular file")
                    content = handle.read()
                try:
                    result = json.loads(content)
                except ValueError:
                    result = content
                res_path.unlink()

        committed = False
        if auto_commit and workspace_dir is not None:
            await trial.commit()
            committed = trial.is_committed

        visible_fs = [m for m in trial.delta.fs_mutations if m.path != result_file_name]
        reported_delta = (
            trial.delta.model_copy(update={"fs_mutations": visible_fs})
            if len(visible_fs) != len(trial.delta.fs_mutations)
            else trial.delta
        )

        return SandboxedToolResult(
            result=result,
            delta=reported_delta,
            decision=trial.decision,
            committed=committed,
        )
    finally:
        if trial is not None and not trial.is_committed:
            await trial.rollback()
        if script_path:
            await asyncio.to_thread(Path(script_path).unlink, missing_ok=True)


@overload
def sandboxed_mcp_tool(
    func: Callable[..., Any],
    *,
    environment: Environment | None = None,
    workspace_dir: str | None = None,
    auto_commit: bool = False,
    client: DryExecClient | None = None,
) -> Callable[..., Awaitable[SandboxedToolResult]]: ...


@overload
def sandboxed_mcp_tool(
    func: None = None,
    *,
    environment: Environment | None = None,
    workspace_dir: str | None = None,
    auto_commit: bool = False,
    client: DryExecClient | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Awaitable[SandboxedToolResult]]]: ...


def sandboxed_mcp_tool(
    func: Callable[..., Any] | None = None,
    *,
    environment: Environment | None = None,
    workspace_dir: str | None = None,
    auto_commit: bool = False,
    client: DryExecClient | None = None,
) -> (
    Callable[..., Awaitable[SandboxedToolResult]]
    | Callable[[Callable[..., Any]], Callable[..., Awaitable[SandboxedToolResult]]]
):
    """Decorator wrapping a sync or async MCP tool function in an isolated trial.

    Decorated tools always return an async coroutine resolving to SandboxedToolResult.
    """

    def decorator(
        fn: Callable[..., Any],
    ) -> Callable[..., Awaitable[SandboxedToolResult]]:
        @functools.wraps(fn)
        async def mcp_wrapper(*args: Any, **kwargs: Any) -> SandboxedToolResult:
            return await sandboxed_mcp_call(
                fn,
                *args,
                environment=environment,
                workspace_dir=workspace_dir,
                auto_commit=auto_commit,
                client=client,
                **kwargs,
            )

        return mcp_wrapper

    if func is not None:
        return decorator(func)
    return decorator
