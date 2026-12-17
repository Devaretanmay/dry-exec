"""Streamlined autonomous execution loop with ephemeral dry-run evaluation and self-correction."""

import asyncio
import inspect
import json
import os
from collections.abc import Awaitable, Callable
from typing import Protocol

from pydantic import ValidationError

from dry_exec.client import DryExecClient
from dry_exec.decision import enforce_escalation
from dry_exec.exceptions import (
    DecisionEscalationError,
    DryExecError,
    SchemaViolationError,
    SyscallBoundaryError,
)
from dry_exec.models import DecisionReceipt, StateDelta
from dry_exec.schemas import Action, Environment

LlmCaller = Callable[[str, list[dict[str, str]]], str | Awaitable[str]]


class AgentLogger(Protocol):
    """Structural logger protocol accepted by Agent for execution tracing."""

    def render_action_header(
        self, environment: Environment, action: Action
    ) -> None: ...
    def render_delta(self, delta: StateDelta, trial_id: int) -> None: ...
    def render_decision(self, decision: DecisionReceipt | None) -> None: ...
    def render_commit_prompt(self, confirmed: bool) -> None: ...
    def render_error(self, error: Exception, trial_id: int) -> None: ...


class AgentExecutionResult:
    """Outcome of an autonomous execution loop trial."""

    def __init__(
        self,
        task: str,
        success: bool,
        trials_conducted: int,
        final_delta: StateDelta | None = None,
        committed: bool = False,
        error_history: list[str] | None = None,
        routing_decision: str = "none",
    ):
        self.task = task
        self.success = success
        self.trials_conducted = trials_conducted
        self.final_delta = final_delta
        self.committed = committed
        self.error_history = error_history or []
        self.routing_decision = routing_decision

    def __repr__(self) -> str:
        return (
            f"AgentExecutionResult(task={self.task!r}, success={self.success}, "
            f"trials={self.trials_conducted}, committed={self.committed})"
        )


class Agent:
    """Autonomous execution loop orchestrating proposal, ephemeral dry-run, and self-correction."""

    def __init__(
        self,
        task: str | None = None,
        llm: LlmCaller | None = None,
        llm_caller: LlmCaller | None = None,
        environment: Environment | None = None,
        client: DryExecClient | None = None,
        logger: AgentLogger | None = None,
        max_retries: int = 3,
        workspace_dir: str | None = None,
    ):
        self.task = task
        self.environment = environment or Environment(
            name="ephemeral_agent_sandbox",
            allowed_mutation_targets={"*"},
            memory_limit_bytes=64 * 1024 * 1024,
        )
        self.client = client or DryExecClient()
        self.logger = logger
        self.max_retries = max_retries
        self.workspace_dir = workspace_dir
        self.llm: LlmCaller = llm or llm_caller or self._resolve_default_llm()

    def _resolve_default_llm(self) -> LlmCaller:
        """Resolve the configured OpenAI caller or fall back to the offline mock when no API key is set."""
        api_key = os.environ.get("OPENAI_API_KEY", "").strip()
        if api_key:
            try:
                import openai  # type: ignore[import-not-found]
            except ImportError as exc:
                raise RuntimeError(
                    "OPENAI_API_KEY is set, but the 'openai' package is not installed. "
                    "Install openai or pass an explicit llm callable."
                ) from exc

            client = openai.OpenAI(api_key=api_key)
            model = os.environ.get("DRY_EXEC_OPENAI_MODEL", "gpt-4.1-mini")

            def _openai_caller(task: str, history: list[dict[str, str]]) -> str:
                resp = client.chat.completions.create(
                    model=model,
                    messages=history,
                    temperature=0.0,
                )
                return resp.choices[0].message.content or "{}"

            return _openai_caller
        return self._default_mock_llm

    async def run(
        self,
        task: str | None = None,
        auto_commit: bool = True,
        force: bool = False,
    ) -> AgentExecutionResult:
        """Executes the autonomous loop: propose -> dry-run -> evaluate receipt -> self-correct / commit.

        A receipt routed to escalation halts the loop and raises DecisionEscalationError unless
        force=True. Workspace mutations are committed only when both auto_commit=True and
        workspace_dir is provided.
        """
        active_task = task or self.task
        if not active_task:
            raise ValueError(
                "Task must be specified either at initialization or in run()."
            )

        conversation_history: list[dict[str, str]] = []
        error_history: list[str] = []

        allowed_desc = (
            "any"
            if "*" in self.environment.allowed_mutation_targets
            else list(self.environment.allowed_mutation_targets)
        )
        system_directive = (
            f"You are an autonomous execution loop operating within the environment: {self.environment.name}.\n"
            f"Permitted mutation targets: {allowed_desc}.\n"
            "Produce JSON containing: action_id, target_resource, mutation_type, and payload."
        )
        conversation_history.append({"role": "system", "content": system_directive})
        conversation_history.append({"role": "user", "content": f"Task: {active_task}"})

        for trial in range(1, self.max_retries + 1):
            if inspect.iscoroutinefunction(self.llm):
                llm_response_text = await self.llm(active_task, conversation_history)
            else:
                raw_result = await asyncio.to_thread(
                    self.llm, active_task, conversation_history
                )
                llm_response_text = (
                    await raw_result if inspect.isawaitable(raw_result) else raw_result
                )
            try:
                action_data = json.loads(llm_response_text)
                action = Action(**action_data)
            except (json.JSONDecodeError, TypeError, ValidationError) as e:
                err_msg = f"Failed to parse proposal into Action schema: {e}"
                error_history.append(err_msg)
                conversation_history.append(
                    {"role": "assistant", "content": llm_response_text}
                )
                conversation_history.append(
                    {
                        "role": "user",
                        "content": f"Schema error: {err_msg}. Please adjust.",
                    }
                )
                continue

            if self.logger is not None:
                self.logger.render_action_header(self.environment, action)

            trial_result = None
            try:
                # A workspace-backed commit runs the trial exactly once. Without a workspace the
                # loop can only evaluate the delta; it must not claim a durable commit it cannot
                # apply.
                if auto_commit and self.workspace_dir:
                    trial_result = await self.client.run_trial(
                        self.environment,
                        action,
                        workspace_dir=self.workspace_dir,
                    )
                    delta: StateDelta = trial_result.delta
                else:
                    delta = await self.client.execute_ephemeral_action(
                        self.environment, action
                    )

                if self.logger is not None:
                    self.logger.render_delta(delta, trial_id=trial)
                    self.logger.render_decision(delta.decision)

                enforce_escalation(delta.decision, force=force)

                routing = (
                    delta.decision.noul_trigger.value
                    if delta.decision is not None
                    else "none"
                )
                if auto_commit and trial_result is not None:
                    await trial_result.commit(force=force)
                    committed = True
                    if self.logger is not None:
                        self.logger.render_commit_prompt(confirmed=True)
                else:
                    committed = False

                return AgentExecutionResult(
                    task=active_task,
                    success=True,
                    trials_conducted=trial,
                    final_delta=delta,
                    committed=committed,
                    error_history=error_history,
                    routing_decision=routing,
                )

            except SchemaViolationError as sve:
                err_msg = f"Schema boundary violation: {sve.violation_type} on target '{sve.invalid_target}'"
                error_history.append(err_msg)
                if self.logger is not None:
                    self.logger.render_error(sve, trial_id=trial)
                conversation_history.append(
                    {"role": "assistant", "content": action.model_dump_json()}
                )
                conversation_history.append(
                    {
                        "role": "user",
                        "content": f"Execution failed: {err_msg}. Permitted targets: {allowed_desc}. Self-correct and provide updated Action JSON.",
                    }
                )

            except SyscallBoundaryError as sbe:
                err_msg = f"Syscall boundary violation: syscall_nr {sbe.syscall_nr} at 0x{sbe.instruction_pointer:x}"
                error_history.append(err_msg)
                if self.logger is not None:
                    self.logger.render_error(sbe, trial_id=trial)
                conversation_history.append(
                    {"role": "assistant", "content": action.model_dump_json()}
                )
                conversation_history.append(
                    {
                        "role": "user",
                        "content": f"Execution failed: {err_msg}. Adjust control flow without invoking restricted syscalls.",
                    }
                )

            except DecisionEscalationError:
                # Escalation is terminal for the loop: it is not a boundary breach that
                # self-correction can resolve, so it must not be absorbed as a boundary error.
                raise

            except DryExecError as dee:
                err_msg = f"Boundary error: {dee}"
                error_history.append(err_msg)
                if self.logger is not None:
                    self.logger.render_error(dee, trial_id=trial)
                conversation_history.append(
                    {"role": "assistant", "content": action.model_dump_json()}
                )
                conversation_history.append(
                    {"role": "user", "content": f"Boundary error: {err_msg}."}
                )
            finally:
                if (
                    trial_result is not None
                    and not trial_result.is_committed
                    and not trial_result.is_rolled_back
                ):
                    await trial_result.rollback()

        return AgentExecutionResult(
            task=active_task,
            success=False,
            trials_conducted=self.max_retries,
            final_delta=None,
            committed=False,
            error_history=error_history,
        )

    def _default_mock_llm(self, task: str, history: list[dict[str, str]]) -> str:
        """Deterministic fallback LLM generator demonstrating proposal and self-correction."""
        last_message = history[-1]["content"] if history else ""
        allowed = (
            "default_resource"
            if "*" in self.environment.allowed_mutation_targets
            else next(iter(self.environment.allowed_mutation_targets))
        )
        if (
            "Schema boundary violation" in last_message
            or "Execution failed" in last_message
        ):
            return json.dumps(
                {
                    "action_id": "act_corrected_02",
                    "target_resource": allowed,
                    "mutation_type": "update",
                    "payload": {"resolution": "corrected_value"},
                }
            )

        return json.dumps(
            {
                "action_id": "act_initial_01",
                "target_resource": allowed,
                "mutation_type": "update",
                "payload": {"state": "active"},
            }
        )


DryExecAgent = Agent
