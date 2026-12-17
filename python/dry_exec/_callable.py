"""Internal AST callable extraction and temporary runner script helpers."""

import ast
import inspect
import tempfile
import textwrap
from collections.abc import Callable, Mapping
from typing import Any


class NonLiteralArgumentError(TypeError):
    """Raised when sandboxed callable arguments cannot safely round-trip via ast.literal_eval."""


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
            "(str, bytes, int, float, bool, None, tuple, list, dict, set); "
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
        node
        for node in module.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    )
    definition.decorator_list = []
    return ast.unparse(definition)


def write_temp_script(script: str, *, prefix: str, directory: str | None = None) -> str:
    """Write a temporary Python script and return its filesystem path."""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".py", prefix=prefix, dir=directory, delete=False
    ) as handle:
        handle.write(script)
        return handle.name
