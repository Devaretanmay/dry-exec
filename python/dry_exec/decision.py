"""System-One decision layer adapters: receipt parsing and escalation routing.

The decision itself is computed by the Rust core from the scalar summary of the state delta; this
module maps the routed receipt onto the type-safe model and enforces escalation at the ergonomic
entry points. No scoring logic is duplicated here.
"""

from collections.abc import Mapping
from typing import Any

from dry_exec.exceptions import DecisionEscalationError
from dry_exec.models import DecisionReceipt, Noul


def parse_decision(raw: Mapping[str, Any] | None) -> DecisionReceipt | None:
    """Maps the FFI decision payload onto the type-safe receipt model."""
    if not raw:
        return None
    return DecisionReceipt(
        choice=raw["choice"],
        risk_score=raw["risk_score"],
        noul_trigger=raw["noul_trigger"],
        reason=raw["reason"],
    )


def is_escalated(receipt: DecisionReceipt | None) -> bool:
    """Whether the receipt requires explicit escalation approval before committing."""
    return receipt is not None and receipt.noul_trigger is Noul.ESCALATE


def enforce_escalation(receipt: DecisionReceipt | None, *, force: bool = False) -> None:
    """Allow only native-equivalent commit decisions.

    ``force`` approves an allowed decision that needs escalation. It never overrides a
    missing, blocked, or violated receipt.
    """
    if receipt is None:
        raise DecisionEscalationError(
            message="Commit refused: missing System-One decision receipt",
            risk_score=0.0,
            reason="missing System-One decision receipt",
            choice="missing",
        )
    if receipt.choice.value in {"blocked", "violated"}:
        raise DecisionEscalationError(
            message=receipt.reason,
            risk_score=receipt.risk_score,
            reason=receipt.reason,
            choice=receipt.choice.value,
        )
    if receipt.noul_trigger is not Noul.ESCALATE or force:
        return
    raise DecisionEscalationError(
        message=receipt.reason,
        risk_score=receipt.risk_score,
        reason=receipt.reason,
        choice=receipt.choice.value,
    )
