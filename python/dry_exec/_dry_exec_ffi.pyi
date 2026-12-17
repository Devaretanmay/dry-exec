"""Type stub for the compiled Rust PyO3 extension module."""

from collections.abc import Sequence
from typing import Any

MockEndpointTuple = tuple[str, str, int, dict[str, str], bytes, int, int]
LegacyMockEndpointTuple = tuple[str, str, int, dict[str, str], bytes]

class IsolationSetupError(Exception): ...

class SyscallBoundaryError(Exception):
    syscall_nr: int
    instruction_pointer: int

class StateDeltaComputationError(Exception): ...

class SchemaViolationError(Exception):
    invalid_target: str
    violation_type: str

class NativeTrial:
    @property
    def scratch_dir(self) -> str: ...
    @property
    def state(self) -> str: ...
    def commit(self, force: bool = False) -> None: ...
    def rollback(self) -> None: ...

def execute_isolated_action(
    action_json: str,
    memory_size: int,
    tmpfs_path: str,
    trigger_blocked_syscall: bool,
    mock_endpoints: Sequence[MockEndpointTuple | LegacyMockEndpointTuple] | None = None,
    request_to_trigger: tuple[str, str, str] | None = None,
    decision_thresholds: tuple[int, int, float] | None = None,
    command: list[str] | None = None,
    allowed_targets: list[str] | None = None,
    workspace_root: str | None = None,
    rootless: bool = False,
) -> dict[str, Any]: ...
def run_native_trial(
    action_json: str,
    memory_size: int,
    mock_endpoints: Sequence[MockEndpointTuple | LegacyMockEndpointTuple] | None = None,
    decision_thresholds: tuple[int, int, float] | None = None,
    command: list[str] | None = None,
    allowed_targets: list[str] | None = None,
    workspace_dir: str | None = None,
    rootless: bool = False,
) -> tuple[dict[str, Any], NativeTrial]: ...
def recover_workspace_journals(workspace_dir: str) -> int: ...
def isolation_capabilities() -> tuple[bool, bool]: ...
def clone_directory(src: str, dst: str) -> None: ...
