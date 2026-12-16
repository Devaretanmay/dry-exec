"""Architectural boundary, packaging, and static contract enforcement tests."""

import ast
from pathlib import Path

import pytest
from pydantic import ValidationError

import dry_exec
from dry_exec import Action, DecisionReceipt, Environment, MockResponse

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


def test_schemas_forbid_mutation_and_unknown_fields():
    """Boundary schemas must remain immutable and reject unexpected keys."""
    resp = MockResponse()
    with pytest.raises(ValidationError):
        resp.status_code = 500  # type: ignore[misc]
    with pytest.raises(ValidationError):
        MockResponse(unexpected=True)  # type: ignore[call-arg]

    env = Environment()
    with pytest.raises(ValidationError):
        env.name = "mutated"  # type: ignore[misc]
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
    """Control-flow helpers must use direct stdlib calls instead of string-built getattr."""
    source = (PACKAGE_DIR / "client.py").read_text(encoding="utf-8")
    assert '"".join(' not in source
