"""Type-safe Pydantic V2 schemas governing the pre-execution boundary."""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from dry_exec.exceptions import SchemaViolationError

DEFAULT_MEMORY_LIMIT_BYTES = 64 * 1024 * 1024


class SecurityLevel(StrEnum):
    """Declared isolation strength, ordered from weakest to strongest.

    Native backends provide PROCESS isolation by default (Linux namespaces + seccomp, macOS
    Seatbelt) and USERNS_LANDLOCK on Linux kernels supporting unprivileged user namespaces
    with Landlock ABI >= 3. Stronger levels fail closed instead of silently degrading.
    """

    NONE = "none"
    PROCESS = "process"
    USERNS_LANDLOCK = "userns_landlock"
    GVISOR = "gvisor"
    MICROVM = "microvm"


class MockResponse(BaseModel):
    """Deterministic mock response definition for a schema-driven API route."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    status_code: int = Field(
        default=200, ge=100, le=599, description="HTTP status code"
    )
    headers: dict[str, str] = Field(
        default_factory=lambda: {"Content-Type": "application/json"},
        description="HTTP response headers",
    )
    body: str = Field(
        default='{"status": "ok"}',
        description="Deterministic mock payload returned by the transparent proxy",
    )
    latency_ms: int = Field(
        default=0,
        ge=0,
        description="Base simulated egress delay in milliseconds before returning the mock response",
    )
    jitter_ms: int = Field(
        default=0,
        ge=0,
        description="Maximum +/- jitter in milliseconds applied around latency_ms",
    )

    @field_validator("headers")
    @classmethod
    def _reject_crlf_headers(cls, headers: dict[str, str]) -> dict[str, str]:
        for name, value in headers.items():
            if not name or any(ch in name for ch in ("\r", "\n", "\x00", ":")):
                raise ValueError(f"Invalid HTTP header name: {name!r}")
            if any(ch in value for ch in ("\r", "\n", "\x00")):
                raise ValueError(f"Invalid HTTP header value for {name!r}")
        return headers


class Action(BaseModel):
    """Proposed state-mutation action originating from the autonomous execution loop."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    action_id: str = Field(
        min_length=1, description="Unique identifier for the action invocation"
    )
    target_resource: str = Field(
        min_length=1,
        description="Designated state target (e.g., field, entity, or path)",
    )
    mutation_type: str = Field(
        min_length=1,
        description="Operation classification (e.g., set, append, delete)",
    )
    payload: dict[str, Any] = Field(
        default_factory=dict, description="State-mutation arguments and parameters"
    )


class Environment(BaseModel):
    """Target execution boundary defining permitted mutation targets, endpoints, and resource limits."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(
        default="default_sandbox", description="Identifier for the target environment"
    )
    allowed_mutation_targets: set[str] = Field(
        default_factory=lambda: {"*"},
        description="Immutable allowlist of state fields or entities permitted for mutation",
    )
    allowed_filesystem_roots: list[str] = Field(
        default_factory=lambda: ["/tmp/dry_exec_ephemeral"],
        description="Ephemeral filesystem roots accessible to the execution layer; the first entry is mounted as the writable ephemeral root",
    )
    allowed_api_endpoints: dict[str, MockResponse] = Field(
        default_factory=dict,
        description="Schema-driven API routes permitted for network interception with deterministic responses",
    )
    memory_limit_bytes: int = Field(
        default=DEFAULT_MEMORY_LIMIT_BYTES,
        ge=0,
        description="Upper memory allocation boundary in bytes",
    )
    max_mutated_bytes: int = Field(
        default=1_048_576,
        gt=0,
        description="Calibrated mutation volume ceiling driving the risk score byte term",
    )
    max_network_calls: int = Field(
        default=16,
        gt=0,
        description="Calibrated intercepted call ceiling driving the risk score network term",
    )
    max_risk_threshold: float = Field(
        default=0.5,
        ge=0.0,
        le=1.0,
        description="Calibrated risk ceiling; a score above it requires escalation",
    )
    credential_masks: dict[str, str] = Field(
        default_factory=dict,
        description="Mapping of phantom tokens to real secrets for zero-leakage masking",
    )
    minimum_security_level: SecurityLevel = Field(
        default=SecurityLevel.PROCESS,
        description="Minimum isolation strength the client must satisfy; stronger unmet levels fail closed",
    )

    def validate_action(self, action: Action) -> None:
        """Enforces synchronous schema validation before crossing the FFI boundary.

        Raises SchemaViolationError immediately if the proposed action targets an unauthorized resource.
        """
        if (
            "*" not in self.allowed_mutation_targets
            and action.target_resource not in self.allowed_mutation_targets
        ):
            raise SchemaViolationError(
                message=(
                    f"Action '{action.action_id}' targeting resource '{action.target_resource}' "
                    f"violates environment boundary for '{self.name}'. Permitted targets: "
                    f"{sorted(self.allowed_mutation_targets)}"
                ),
                invalid_target=action.target_resource,
                violation_type="unauthorized_mutation_target",
            )
