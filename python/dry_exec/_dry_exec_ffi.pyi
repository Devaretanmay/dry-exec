"""Type stub for the compiled Rust PyO3 extension module."""

from typing import Any, Dict, List, Optional, Sequence, Tuple

MockEndpointTuple = Tuple[str, str, int, Dict[str, str], bytes, int, int]
LegacyMockEndpointTuple = Tuple[str, str, int, Dict[str, str], bytes]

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
    mock_endpoints: Optional[
        Sequence[MockEndpointTuple | LegacyMockEndpointTuple]
    ] = None,
    request_to_trigger: Optional[Tuple[str, str, str]] = None,
    decision_thresholds: Optional[Tuple[int, int, float]] = None,
    command: Optional[List[str]] = None,
    allowed_targets: Optional[List[str]] = None,
    workspace_root: Optional[str] = None,
    rootless: bool = False,
) -> Dict[str, Any]: ...
def run_native_trial(
    action_json: str,
    memory_size: int,
    mock_endpoints: Optional[
        Sequence[MockEndpointTuple | LegacyMockEndpointTuple]
    ] = None,
    decision_thresholds: Optional[Tuple[int, int, float]] = None,
    command: Optional[List[str]] = None,
    allowed_targets: Optional[List[str]] = None,
    workspace_dir: Optional[str] = None,
    rootless: bool = False,
) -> Tuple[Dict[str, Any], NativeTrial]: ...
def recover_workspace_journals(workspace_dir: str) -> int: ...
def isolation_capabilities() -> Tuple[bool, bool]: ...
def clone_directory(src: str, dst: str) -> None: ...
