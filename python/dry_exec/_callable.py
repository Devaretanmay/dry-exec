"""Internal AST callable extraction and temporary runner script helpers."""

import ast
import asyncio
import concurrent.futures
import inspect
import tempfile
import textwrap
import uuid
from collections.abc import Callable, Coroutine, Mapping
from typing import TYPE_CHECKING, Any, TypeVar

if TYPE_CHECKING:
    from dry_exec.schemas import Action

_T = TypeVar("_T")


class NonLiteralArgumentError(TypeError):
    """Raised when sandboxed callable arguments cannot safely round-trip via ast.literal_eval."""


def exec_coro_safely(coro: Coroutine[Any, Any, _T]) -> _T:
    """Execute a coroutine from synchronous code even when an event loop is already running."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop is not None and loop.is_running():
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(asyncio.run, coro)
            return future.result()
    return asyncio.run(coro)


def validate_literal_args(
    args: tuple[Any, ...], kwargs: Mapping[str, Any]
) -> tuple[str, str]:
    """Verify args and kwargs serialize strictly as Python literal ASTs."""
    args_tuple = tuple(args)
    kwargs_dict = dict(kwargs)
    args_repr = repr(args_tuple)
    kwargs_repr = repr(kwargs_dict)
    try:
        parsed_args = ast.literal_eval(args_repr)
        parsed_kwargs = ast.literal_eval(kwargs_repr)
    except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError) as exc:
        raise NonLiteralArgumentError(
            "Sandboxed callables accept only literal-serializable arguments "
            "(str, bytes, int, float, bool, None, tuple, list, dict, non-empty set); "
            "pass custom objects as serialized primitives instead."
        ) from exc

    if not isinstance(parsed_args, tuple) or not isinstance(parsed_kwargs, dict):
        raise NonLiteralArgumentError(
            "Sandboxed callable arguments must deserialize to (tuple, dict)."
        )
    return args_repr, kwargs_repr


def extract_callable_source(fn: Callable[..., Any]) -> str:
    """Return dedented, decorator-free source code for a Python function."""
    source = textwrap.dedent(inspect.getsource(fn))
    module = ast.parse(source)
    definition = next(
        (
            node
            for node in module.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ),
        None,
    )
    if definition is None:
        raise TypeError(
            f"Cannot extract standalone function definition for {fn!r}; pass a named def/async def."
        )
    definition.decorator_list = []
    return ast.unparse(definition)


def build_callable_script(
    fn: Callable[..., Any],
    args: tuple[Any, ...],
    kwargs: Mapping[str, Any],
    *,
    result_file_name: str | None = None,
) -> str:
    """Build one isolated runner script for synchronous or asynchronous callables."""
    args_repr, kwargs_repr = validate_literal_args(args, kwargs)
    source = extract_callable_source(fn)
    invocation = f"{fn.__name__}(*{args_repr}, **{kwargs_repr})"
    is_async = inspect.iscoroutinefunction(fn)
    if is_async:
        invocation = f"await {invocation}"
    if result_file_name is None:
        body = f"{f'asyncio.run({invocation[6:]})' if is_async else invocation}\n"
    else:
        body = (
            "async def _dex_entry():\n"
            f"    res = {invocation}\n"
            "    try:\n"
            "        data = json.dumps(res)\n"
            "    except (TypeError, ValueError):\n"
            "        data = json.dumps(str(res))\n"
            f'    with open({result_file_name!r}, "w") as f:\n'
            "        f.write(data)\n\n"
            'if __name__ == "__main__":\n'
            "    asyncio.run(_dex_entry())\n"
        )
    imports = "import asyncio\nimport inspect\nimport os\nimport sys\nfrom pathlib import Path\n"
    if result_file_name is not None:
        imports += "import json\n"
    return f"{imports}{source}\n\n{body}"


def extract_command_from_mapping(container: Mapping[str, Any]) -> list[str] | None:
    """Extract an argv command list from an action payload or fallback kwargs mapping."""
    raw_command = container.get("command")
    if isinstance(raw_command, list):
        return [str(part) for part in raw_command]
    if isinstance(raw_command, str) and raw_command.strip():
        return ["/bin/sh", "-c", raw_command]
    return None


def build_execute_action(
    *,
    action_prefix: str,
    target_resource: str,
    command: list[str],
    args: tuple[Any, ...],
    kwargs: Mapping[str, Any],
    extra_payload: Mapping[str, Any] | None = None,
) -> "Action":
    """Construct a validated execution Action from resolved command argv and call arguments."""
    from dry_exec.schemas import Action

    payload: dict[str, Any] = {
        "args": [str(a) for a in args],
        "kwargs": {k: str(v) for k, v in kwargs.items()},
        "command": command,
    }
    if extra_payload:
        payload.update(extra_payload)
    return Action(
        action_id=f"{action_prefix}_{target_resource}_{uuid.uuid4().hex[:6]}",
        target_resource=target_resource,
        mutation_type="execute",
        payload=payload,
    )


def write_temp_script(script: str, *, prefix: str, directory: str | None = None) -> str:
    """Write a temporary Python script and return its filesystem path."""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".py", prefix=prefix, dir=directory, delete=False
    ) as handle:
        handle.write(script)
        return handle.name
