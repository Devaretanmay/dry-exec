"""Internal AST callable extraction and temporary runner script helpers."""

import ast
import inspect
import tempfile
import textwrap
from typing import Any, Callable, Optional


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


def write_temp_script(
    script: str, *, prefix: str, directory: Optional[str] = None
) -> str:
    """Write a temporary Python script and return its filesystem path."""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".py", prefix=prefix, dir=directory, delete=False
    ) as handle:
        handle.write(script)
        return handle.name
