"""Architectural boundary, packaging, and static contract enforcement tests."""

import ast
import asyncio
from pathlib import Path

import pytest
from pydantic import ValidationError

import dry_exec
from dry_exec import (
    Action,
    Choice,
    DecisionReceipt,
    Environment,
    FsMutation,
    MockResponse,
    Noul,
    StateDelta,
    Trial,
    _callable_command,
    sandboxed_mcp_call,
)

PACKAGE_DIR = Path(dry_exec.__file__).resolve().parent


def _imported_internal_modules(file_path: Path) -> set[str]:
    tree = ast.parse(file_path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            if node.module.startswith("dry_exec."):
                imported.add(node.module.split(".")[1])
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("dry_exec."):
                    imported.add(alias.name.split(".")[1])
    return imported


def test_public_exports_resolve():
    """Every symbol listed in dry_exec.__all__ must exist on the package."""
    for name in dry_exec.__all__:
        assert hasattr(dry_exec, name), f"Missing exported symbol: {name}"


def test_core_modules_have_acyclic_dependencies():
    """Leaf model, schema, exception, and callable helpers must not depend on runtime layers."""
    forbidden_runtime_layers = {"client", "agent", "mcp", "decision"}
    for leaf in ("exceptions.py", "models.py", "_callable.py"):
        deps = _imported_internal_modules(PACKAGE_DIR / leaf)
        violations = deps & forbidden_runtime_layers
        assert not violations, f"{leaf} illegally depends on {violations}"

    schema_deps = _imported_internal_modules(PACKAGE_DIR / "schemas.py")
    assert schema_deps <= {"exceptions"}


def test_typing_artifacts_present_and_stub_covers_ffi():
    """PEP 561 marker and FFI stub must exist and declare every public native attribute."""
    assert (PACKAGE_DIR / "py.typed").is_file()
    stub_path = PACKAGE_DIR / "_dry_exec_ffi.pyi"
    assert stub_path.is_file()

    stub_tree = ast.parse(stub_path.read_text(encoding="utf-8"))
    declared = set()
    for node in stub_tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            declared.add(node.name)

    from dry_exec import _dry_exec_ffi

    native_public = {name for name in dir(_dry_exec_ffi) if not name.startswith("_")}
    missing = native_public - declared
    assert not missing, f"_dry_exec_ffi.pyi missing declarations: {sorted(missing)}"

    import inspect

    stub_funcs = {
        node.name: [arg.arg for arg in node.args.args]
        for node in stub_tree.body
        if isinstance(node, ast.FunctionDef)
    }
    for fn_name, stub_params in stub_funcs.items():
        fn_obj = getattr(_dry_exec_ffi, fn_name)
        sig_params = list(inspect.signature(fn_obj).parameters)
        msg = (
            f"Signature mismatch for {fn_name}: stub={stub_params}, native={sig_params}"
        )
        assert sig_params == stub_params, msg


def test_schemas_forbid_mutation_and_unknown_fields():
    """Boundary schemas must remain immutable and reject unexpected keys."""
    resp = MockResponse()
    with pytest.raises(ValidationError):
        resp.status_code = 500
    with pytest.raises(ValidationError):
        MockResponse(unexpected=True)  # type: ignore[call-arg]

    env = Environment()
    with pytest.raises(ValidationError):
        env.name = "mutated"
    with pytest.raises(ValidationError):
        Action(
            action_id="a1",
            target_resource="*",
            mutation_type="noop",
            extra_field=1,  # type: ignore[call-arg]
        )

    with pytest.raises(ValidationError):
        DecisionReceipt(
            choice="allowed",  # type: ignore[arg-type]
            risk_score=1.5,
            noul_trigger="auto_commit",  # type: ignore[arg-type]
            reason="out of range",
        )


def test_no_dynamic_getattr_obfuscation_in_client():
    """Control-flow helpers must not construct obfuscated dynamic attribute names."""
    source = (PACKAGE_DIR / "client.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and len(node.args) >= 2
        ):
            assert isinstance(node.args[1], ast.Constant) and isinstance(
                node.args[1].value, str
            ), "getattr in client.py must use an explicit string literal attribute name"


def test_schema_and_model_field_bounds_enforced():
    """Negative limits, invalid statuses, CRLF headers, and unknown mutations fail closed."""
    with pytest.raises(ValidationError):
        FsMutation(mutation_type="renamed", path="x.txt")  # type: ignore[arg-type]

    with pytest.raises(ValidationError):
        Action(action_id="", target_resource="*", mutation_type="execute")

    with pytest.raises(ValidationError):
        Action(action_id="a1", target_resource="", mutation_type="execute")

    with pytest.raises(ValidationError):
        Action(action_id="a1", target_resource="*", mutation_type="")

    with pytest.raises(ValidationError):
        Environment(memory_limit_bytes=-1)

    with pytest.raises(ValidationError):
        MockResponse(status_code=99)

    with pytest.raises(ValidationError):
        MockResponse(status_code=600)

    with pytest.raises(ValidationError):
        MockResponse(headers={"X-Test": "ok\r\nSet-Cookie: evil=1"})

    with pytest.raises(ValidationError):
        MockResponse(headers={"X-Test\nInjected": "ok"})


def test_callable_literal_args_rejected_before_sandbox():
    """Non-literal custom objects fail fast in Python before temp script creation."""

    class CustomObj:
        def __repr__(self) -> str:
            return "(__import__('os').system('id'))"

    def sample(value):
        return value

    with pytest.raises(TypeError, match="literal-serializable"):
        _callable_command(sample, (CustomObj(),), {})

    with pytest.raises(TypeError, match="named def/async def"):
        _callable_command(lambda x: x, (1,), {})


@pytest.mark.asyncio
async def test_mcp_call_rejects_non_literal_args_without_fallback():
    """MCP runner propagates literal validation TypeError rather than falling back."""

    class NonLiteral:
        pass

    def sample_tool(item):
        return item

    with pytest.raises(TypeError, match="literal-serializable"):
        await sandboxed_mcp_call(sample_tool, NonLiteral())


@pytest.mark.asyncio
async def test_trial_lifecycle_state_transitions_and_concurrent_commit(tmp_path):
    """Trial enforces valid state transitions and single-shot concurrent commit."""
    scratch = tmp_path / "scratch"
    workspace = tmp_path / "workspace"
    scratch.mkdir()
    workspace.mkdir()
    (scratch / "result.txt").write_text("committed", encoding="utf-8")

    delta = StateDelta(
        fs_mutations=[FsMutation(mutation_type="created", path="result.txt")],
        total_bytes_mutated=9,
        duration_nanos=100,
        decision=DecisionReceipt(
            choice=Choice.ALLOWED,
            risk_score=0.0,
            noul_trigger=Noul.AUTO_COMMIT,
            reason="safe",
        ),
    )
    trial = Trial(
        delta=delta,
        environment=Environment(),
        action=Action(action_id="t1", target_resource="*", mutation_type="write"),
        scratch_dir=str(scratch),
        workspace_dir=str(workspace),
    )

    await asyncio.gather(trial.commit(), trial.commit())
    assert trial.is_committed is True
    assert trial.is_rolled_back is False
    assert (workspace / "result.txt").read_text(encoding="utf-8") == "committed"

    await trial.rollback()
    assert trial.is_committed is True

    rolled = Trial(
        delta=delta,
        environment=Environment(),
        action=Action(action_id="t2", target_resource="*", mutation_type="write"),
    )
    await asyncio.gather(rolled.rollback(), rolled.rollback())
    assert rolled.is_rolled_back is True
    with pytest.raises(RuntimeError, match="already been rolled back"):
        await rolled.commit()
