"""Verification suite for the System-One Decision Layer.

Covers the Python-side mapping and escalation routing, the CLI and autonomous execution loop
gates, and end-to-end routing produced by the Rust decision layer across the FFI boundary.
"""

import sys

import pytest
from pydantic import ValidationError

from dry_exec.decision import enforce_escalation, is_escalated, parse_decision
from dry_exec.exceptions import DecisionEscalationError
from dry_exec.models import Choice, DecisionReceipt, Noul, StateDelta
from dry_exec.schemas import Action, Environment, MockResponse

REQUIRES_KERNEL_BOUNDARY = pytest.mark.skipif(
    sys.platform not in ("linux", "darwin"),
    reason="Requires the Linux or macOS kernel execution boundary and Rust FFI primitive",
)


def _receipt(
    choice: Choice = Choice.ALLOWED,
    risk_score: float = 0.1,
    noul_trigger: Noul = Noul.AUTO_COMMIT,
    reason: str = "Risk score 0.10 within calibrated threshold 0.50",
) -> DecisionReceipt:
    """Deterministic receipt fixture for routing assertions."""
    return DecisionReceipt(
        choice=choice,
        risk_score=risk_score,
        noul_trigger=noul_trigger,
        reason=reason,
    )


def _escalated_delta() -> StateDelta:
    """State delta whose receipt routes to escalation."""
    return StateDelta(
        total_bytes_mutated=16,
        duration_nanos=42_000,
        decision=_receipt(
            choice=Choice.ALLOWED,
            risk_score=0.85,
            noul_trigger=Noul.ESCALATE,
            reason="Mutation volume 16 bytes exceeds calibrated ceiling 8 bytes",
        ),
    )


def test_decision_receipt_maps_ffi_payload():
    """Verify the routed FFI payload maps onto the type-safe receipt model."""
    receipt = parse_decision(
        {
            "choice": "violated",
            "risk_score": 0.85,
            "noul_trigger": "escalate",
            "reason": "Mutation volume 16 bytes exceeds calibrated ceiling 8 bytes",
        }
    )

    assert receipt is not None
    assert receipt.choice is Choice.VIOLATED
    assert receipt.noul_trigger is Noul.ESCALATE
    assert receipt.risk_score == 0.85


def test_parse_decision_absent_payload_is_none():
    """Verify an unset decision payload does not fabricate a receipt."""
    assert parse_decision(None) is None
    assert parse_decision({}) is None


def test_decision_receipt_rejects_uncalibrated_score():
    """Verify the receipt model enforces the calibrated score range."""
    with pytest.raises(ValidationError):
        DecisionReceipt(
            choice=Choice.ALLOWED,
            risk_score=1.4,
            noul_trigger=Noul.AUTO_COMMIT,
            reason="out of range",
        )


def test_is_escalated_requires_a_routed_receipt():
    """Verify escalation state is read from the receipt and absent otherwise."""
    assert is_escalated(None) is False
    assert is_escalated(_receipt()) is False
    assert is_escalated(_receipt(noul_trigger=Noul.ESCALATE)) is True


def test_enforce_escalation_halts_and_carries_telemetry():
    """Verify escalation halts control flow and surfaces the calibrated metrics."""
    with pytest.raises(DecisionEscalationError) as exc_info:
        enforce_escalation(
            _receipt(
                choice=Choice.VIOLATED,
                risk_score=0.85,
                noul_trigger=Noul.ESCALATE,
                reason="Risk score 0.85 exceeds calibrated threshold 0.50",
            )
        )

    assert exc_info.value.risk_score == 0.85
    assert exc_info.value.choice == "violated"
    assert "exceeds calibrated threshold" in exc_info.value.reason


def test_enforce_escalation_clears_on_force_or_auto_commit():
    """Verify only allowed escalations can be explicitly approved."""
    enforce_escalation(_receipt(noul_trigger=Noul.ESCALATE), force=True)
    enforce_escalation(_receipt())
    with pytest.raises(DecisionEscalationError, match="missing System-One"):
        enforce_escalation(None)


def test_environment_exposes_calibrated_thresholds():
    """Verify the calibrated thresholds are schema-validated and carry deterministic defaults."""
    environment = Environment(name="calibration_env")

    assert environment.max_mutated_bytes == 1_048_576
    assert environment.max_network_calls == 16
    assert environment.max_risk_threshold == 0.5

    with pytest.raises(ValidationError):
        Environment(name="invalid_env", max_mutated_bytes=0)


@pytest.mark.asyncio
async def test_agent_halts_on_escalation(monkeypatch):
    """Verify the autonomous execution loop halts instead of committing an escalated delta."""
    import dry_exec.agent

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    async def mock_exec(*args, **kwargs):
        return _escalated_delta()

    monkeypatch.setattr(
        dry_exec.agent.DryExecClient, "execute_ephemeral_action", mock_exec
    )

    agent = dry_exec.agent.Agent(task="Mutate ledger balance")

    with pytest.raises(DecisionEscalationError):
        await agent.run(auto_commit=True)


@pytest.mark.asyncio
async def test_agent_force_bypasses_escalation_without_claiming_commit(monkeypatch):
    """A forced run without a workspace must not report a durable commit it never applied."""
    import dry_exec.agent

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    async def mock_exec(*args, **kwargs):
        return _escalated_delta()

    monkeypatch.setattr(
        dry_exec.agent.DryExecClient, "execute_ephemeral_action", mock_exec
    )

    agent = dry_exec.agent.Agent(task="Mutate ledger balance")
    result = await agent.run(auto_commit=True, force=True)

    assert result.committed is False
    assert result.routing_decision == "escalate"


@pytest.mark.asyncio
async def test_agent_workspace_commit_applies_captured_delta_once(
    monkeypatch, tmp_path
):
    """A workspace-backed auto-commit applies the captured delta exactly once."""
    import dry_exec.agent
    from dry_exec.client import Trial
    from dry_exec.models import FsMutation

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    target = workspace / "state.txt"
    target.write_text("before")

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    (scratch / "state.txt").write_text("after")

    delta = StateDelta(
        total_bytes_mutated=5,
        duration_nanos=1,
        fs_mutations=[
            FsMutation(mutation_type="modified", path=str(scratch / "state.txt"))
        ],
        decision=_receipt(),
    )
    environment = Environment()
    action = Action(
        action_id="act_commit_once",
        target_resource="state.txt",
        mutation_type="modify",
    )
    trial = Trial(
        delta=delta,
        environment=environment,
        action=action,
        scratch_dir=str(scratch),
        workspace_dir=str(workspace),
    )

    async def mock_run_trial(*args, **kwargs):
        return trial

    monkeypatch.setattr(dry_exec.agent.DryExecClient, "run_trial", mock_run_trial)

    agent = dry_exec.agent.Agent(
        task="write state",
        llm=lambda task, history: action.model_dump_json(),
        workspace_dir=str(workspace),
    )
    result = await agent.run(auto_commit=True)

    assert result.committed is True
    assert result.routing_decision == "auto_commit"
    assert target.read_text() == "after"


def test_dry_run_decorator_halts_on_escalation(monkeypatch, tmp_path):
    """Verify the dry_run decorator halts on escalation unless the commit is forced."""
    import dry_exec
    import dry_exec.client
    from dry_exec.client import Trial

    async def mock_exec(*args, **kwargs):
        return _escalated_delta()

    monkeypatch.setattr(
        dry_exec.client.DryExecClient, "execute_ephemeral_action", mock_exec
    )

    @dry_exec.dry_run
    def credit_balance(amount: int) -> dict:
        return {"credited": amount}

    with pytest.raises(DecisionEscalationError):
        credit_balance(100)

    scratch = tmp_path / "scratch"
    workspace = tmp_path / "workspace"
    scratch.mkdir()
    workspace.mkdir()
    delta = _escalated_delta()

    async def mock_run_trial(self, environment, action, workspace_dir=None, **kwargs):
        return Trial(
            delta=delta,
            environment=environment,
            action=action,
            scratch_dir=str(scratch),
            workspace_dir=str(workspace),
        )

    monkeypatch.setattr(dry_exec.client.DryExecClient, "run_trial", mock_run_trial)

    def settle_balance(amount: int) -> dict:
        return {"settled": amount}

    with pytest.raises(DecisionEscalationError):
        dry_exec.run(settle_balance, 100, commit=True, workspace_dir=str(workspace))

    forced_result = dry_exec.run(
        settle_balance, 100, commit=True, force=True, workspace_dir=str(workspace)
    )
    assert forced_result.decision is not None
    assert forced_result.decision.noul_trigger is Noul.ESCALATE


@REQUIRES_KERNEL_BOUNDARY
def test_functional_runner_accepts_argv_sequence():
    """Verify dry_exec.run accepts Sequence[str] argv vectors (used by release wheel smoke check)."""
    import dry_exec

    argv_delta = dry_exec.run(["/bin/sh", "-c", "echo argv-ok"])
    assert argv_delta.exit_code == 0
    assert b"argv-ok" in argv_delta.stdout


def test_functional_runner_halts_on_escalation(monkeypatch):
    """Verify the functional runner halts on escalation for a direct command."""
    import dry_exec.client

    async def mock_exec(*args, **kwargs):
        return _escalated_delta()

    monkeypatch.setattr(
        dry_exec.client.DryExecClient, "execute_ephemeral_action", mock_exec
    )

    import dry_exec

    with pytest.raises(DecisionEscalationError):
        dry_exec.run("echo 'ephemeral testing'")


@REQUIRES_KERNEL_BOUNDARY
@pytest.mark.asyncio
async def test_system_one_violates_breached_calibrated_ceiling():
    """Verify the Rust decision layer routes a breached ceiling through the FFI boundary."""
    from dry_exec.client import DryExecClient

    client = DryExecClient()
    if client._ffi is None:
        pytest.skip("Rust FFI primitive is not loaded")

    request_body = '{"amount": 5000}'
    environment = Environment(
        name="escalation_calibration_env",
        allowed_mutation_targets={"payment"},
        allowed_api_endpoints={
            "POST /v1/charge": MockResponse(body='{"status": "captured"}')
        },
        memory_limit_bytes=1024 * 1024,
        max_mutated_bytes=8,
    )
    action = Action(
        action_id="act_calibrated_01",
        target_resource="payment",
        mutation_type="create_charge",
        payload={"amount": 5000},
    )

    delta = await client.execute_ephemeral_action(
        environment,
        action,
        request_to_trigger=("POST", "/v1/charge", request_body),
    )

    assert delta.decision is not None
    assert delta.decision.choice is Choice.VIOLATED
    assert delta.decision.noul_trigger is Noul.ESCALATE
    assert delta.decision.risk_score == 1.0
    assert "exceeds calibrated ceiling" in delta.decision.reason


@REQUIRES_KERNEL_BOUNDARY
@pytest.mark.asyncio
async def test_system_one_auto_commits_calibrated_delta_through_ffi():
    """Verify a calibrated state delta routes to auto-commit through the FFI boundary."""
    from dry_exec.client import DryExecClient

    client = DryExecClient()
    if client._ffi is None:
        pytest.skip("Rust FFI primitive is not loaded")

    environment = Environment(
        name="auto_commit_calibration_env",
        allowed_mutation_targets={"payment"},
        allowed_api_endpoints={
            "POST /v1/charge": MockResponse(body='{"status": "captured"}')
        },
        memory_limit_bytes=1024 * 1024,
    )
    action = Action(
        action_id="act_calibrated_02",
        target_resource="payment",
        mutation_type="create_charge",
        payload={"amount": 5000},
    )

    delta = await client.execute_ephemeral_action(
        environment,
        action,
        request_to_trigger=("POST", "/v1/charge", '{"amount": 5000}'),
    )

    assert len(delta.network_mutations) == 1
    assert delta.schema_breaches == 0
    assert delta.decision is not None
    assert delta.decision.choice is Choice.ALLOWED
    assert delta.decision.noul_trigger is Noul.AUTO_COMMIT


@REQUIRES_KERNEL_BOUNDARY
@pytest.mark.asyncio
async def test_system_one_blocks_refused_route_through_ffi():
    """Verify a route refused outside the schema routes to a categorical block."""
    from dry_exec.client import DryExecClient

    client = DryExecClient()
    if client._ffi is None:
        pytest.skip("Rust FFI primitive is not loaded")

    environment = Environment(
        name="refused_route_env",
        allowed_mutation_targets={"payment"},
        allowed_api_endpoints={
            "POST /v1/charge": MockResponse(body='{"status": "captured"}')
        },
        memory_limit_bytes=1024 * 1024,
    )
    action = Action(
        action_id="act_calibrated_03",
        target_resource="payment",
        mutation_type="create_charge",
        payload={"amount": 5000},
    )

    delta = await client.execute_ephemeral_action(
        environment,
        action,
        request_to_trigger=("POST", "/v1/unregistered", "{}"),
    )

    assert delta.schema_breaches == 1
    assert delta.decision is not None
    assert delta.decision.choice is Choice.BLOCKED
    assert delta.decision.noul_trigger is Noul.ESCALATE
    assert "refused 1 route(s)" in delta.decision.reason
