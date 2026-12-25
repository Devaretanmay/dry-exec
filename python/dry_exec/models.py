"""Type-safe models representing deterministic state deltas in Python."""

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Choice(StrEnum):
    """Categorical validation of a state delta against environment rules."""

    ALLOWED = "allowed"
    BLOCKED = "blocked"
    VIOLATED = "violated"


class Noul(StrEnum):
    """Escalation state routed from the System-One decision layer."""

    AUTO_COMMIT = "auto_commit"
    ESCALATE = "escalate"


class DecisionReceipt(BaseModel):
    """Deterministic System-One decision receipt for a single state delta."""

    model_config = ConfigDict(frozen=True)

    choice: Choice = Field(description="Categorical validation outcome")
    risk_score: float = Field(
        ge=0.0, le=1.0, description="Calibrated risk metric in [0.0, 1.0]"
    )
    noul_trigger: Noul = Field(
        description="Escalation routing for the autonomous execution loop"
    )
    reason: str = Field(
        description="Interpolated system reason emitted by the decision layer"
    )


class ByteDelta(BaseModel):
    """Discrete byte delta within an isolated memory page or ephemeral file."""

    model_config = ConfigDict(frozen=True)

    offset: int = Field(
        description="Relative byte offset from start of mapped region or file"
    )
    original: bytes = Field(description="Pre-execution baseline byte sequence")
    mutated: bytes = Field(description="Post-execution mutated byte sequence")


class PageMutation(BaseModel):
    """Memory mutation detected on an isolated virtual memory page."""

    model_config = ConfigDict(frozen=True)

    page_index: int = Field(description="Index of the 4KB memory page")
    page_address: int = Field(description="Virtual address of the page")
    deltas: list[ByteDelta] = Field(
        default_factory=list, description="List of discrete byte mutations"
    )


class FsMutation(BaseModel):
    """Ephemeral filesystem mutation within the isolated mount namespace."""

    model_config = ConfigDict(frozen=True)

    mutation_type: Literal["created", "modified", "deleted"] = Field(
        description="Classification: created, modified, or deleted"
    )
    path: str = Field(description="Relative path of the target inode")
    mode: int | None = Field(default=None, description="POSIX file mode")
    size: int | None = Field(default=None, description="File size in bytes")
    deltas: list[ByteDelta] = Field(
        default_factory=list, description="Byte deltas for modified files"
    )
    is_deferred_execution_hazard: bool = Field(
        default=False,
        description="Whether the mutation targets persistent execution hooks outside the turn perimeter",
    )
    original_size: int | None = Field(
        default=None, description="Full pre-execution baseline size in bytes"
    )
    mutated_size: int | None = Field(
        default=None, description="Full post-execution mutated size in bytes"
    )
    captured_original_bytes: int | None = Field(
        default=None, description="Captured prefix length for the baseline file"
    )
    captured_mutated_bytes: int | None = Field(
        default=None, description="Captured prefix length for the mutated file"
    )
    capture_complete: bool | None = Field(
        default=None,
        description="True when captured byte deltas contain complete file contents without truncation",
    )
    truncated: bool = Field(
        default=False,
        description="Whether captured byte deltas were truncated by max_capture_bytes",
    )
    original_sha256: str | None = Field(
        default=None, description="Hex-encoded SHA-256 digest of the baseline file"
    )
    mutated_sha256: str | None = Field(
        default=None, description="Hex-encoded SHA-256 digest of the mutated file"
    )


class InterceptedRequest(BaseModel):
    """Outbound network request intercepted by the transparent proxy boundary."""

    model_config = ConfigDict(frozen=True)

    method: str = Field(description="HTTP request method")
    url: str = Field(description="Target request URL path")
    headers: dict[str, str] = Field(
        default_factory=dict, description="Captured request headers"
    )
    request_body: bytes = Field(
        default=b"", description="Captured outbound request body"
    )
    response_status: int = Field(
        description="HTTP status code returned by transparent proxy"
    )
    response_body: bytes = Field(
        default=b"", description="Mock response payload returned by transparent proxy"
    )


class StateDelta(BaseModel):
    """Complete deterministic state delta computed post-execution."""

    model_config = ConfigDict(frozen=True)

    memory_mutations: list[PageMutation] = Field(
        default_factory=list,
        description="Isolated memory mutations grouped by virtual page",
    )
    fs_mutations: list[FsMutation] = Field(
        default_factory=list,
        description="Ephemeral filesystem mutations recorded in tmpfs overlay, APFS clone, or scratch workspace",
    )
    network_mutations: list[InterceptedRequest] = Field(
        default_factory=list,
        description="Outbound network mutations intercepted by the transparent proxy",
    )
    schema_breaches: int = Field(
        default=0,
        description="Intercepted routes the transparent proxy refused outside the schema",
    )
    network_calls: int = Field(
        default=0,
        description="Total intercepted requests, including bounded-capture overflow",
    )
    deferred_execution_hazards: int = Field(
        default=0,
        description="Count of detected persistent execution hook mutations",
    )
    total_bytes_mutated: int = Field(description="Aggregate count of mutated bytes")
    duration_nanos: int = Field(
        description="State delta computation latency in nanoseconds"
    )
    stdout: bytes = Field(default=b"", description="Captured isolated stdout")
    stderr: bytes = Field(default=b"", description="Captured isolated stderr")
    stdout_truncated: bool = Field(
        default=False, description="Whether captured stdout was bounded and truncated"
    )
    stderr_truncated: bool = Field(
        default=False, description="Whether captured stderr was bounded and truncated"
    )
    exit_code: int = Field(default=0, description="Isolated action exit status")
    decision: DecisionReceipt | None = Field(
        default=None,
        description="System-One decision receipt routed from the execution layer",
    )
