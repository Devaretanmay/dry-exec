"""Type stub for the compiled Rust PyO3 extension module."""

from collections.abc import Sequence
from typing import TypedDict

MockEndpointTuple = tuple[str, str, int, dict[str, str], bytes, int, int]
LegacyMockEndpointTuple = tuple[str, str, int, dict[str, str], bytes]

class RawByteDeltaDict(TypedDict):
    offset: int
    original: list[int] | bytes
    mutated: list[int] | bytes

class RawPageMutationDict(TypedDict):
    page_address: int
    original_bytes: list[int] | bytes
    mutated_bytes: list[int] | bytes

class RawFsMutationDict(TypedDict, total=False):
    path: str
    mutation_type: str
    mode: int | None
    size: int | None
    deltas: list[RawByteDeltaDict]
    is_deferred_execution_hazard: bool
    original_size: int | None
    mutated_size: int | None
    captured_original_bytes: int | None
    captured_mutated_bytes: int | None
    capture_complete: bool | None
    truncated: bool
    original_sha256: str | None
    mutated_sha256: str | None

class RawNetworkMutationDict(TypedDict, total=False):
    method: str
    url: str
    headers: dict[str, str]
    request_body: list[int] | bytes
    response_status: int
    response_body: list[int] | bytes

class RawDecisionDict(TypedDict):
    choice: str
    risk_score: float
    confidence: float
    reason: str
    noul_trigger: str

class RawStateDeltaDict(TypedDict, total=False):
    memory_mutations: list[RawPageMutationDict]
    fs_mutations: list[RawFsMutationDict]
    network_mutations: list[RawNetworkMutationDict]
    schema_breaches: int
    deferred_execution_hazards: int
    total_bytes_mutated: int
    duration_nanos: int
    stdout: list[int] | bytes
    stderr: list[int] | bytes
    stdout_truncated: bool
    stderr_truncated: bool
    exit_code: int
    decision: RawDecisionDict | None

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
) -> RawStateDeltaDict: ...
def run_native_trial(
    action_json: str,
    memory_size: int,
    mock_endpoints: Sequence[MockEndpointTuple | LegacyMockEndpointTuple] | None = None,
    decision_thresholds: tuple[int, int, float] | None = None,
    command: list[str] | None = None,
    allowed_targets: list[str] | None = None,
    workspace_dir: str | None = None,
    rootless: bool = False,
) -> tuple[RawStateDeltaDict, NativeTrial]: ...
def recover_workspace_journals(workspace_dir: str) -> int: ...
def isolation_capabilities() -> tuple[bool, bool]: ...
def clone_directory(src: str, dst: str) -> None: ...
