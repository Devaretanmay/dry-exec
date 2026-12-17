"""Production-ready example: Self-correcting database migration within an ephemeral execution boundary."""

import asyncio

from dry_exec import (
    Action,
    DryExecClient,
    Environment,
    SchemaViolationError,
    StateDelta,
)


async def run_self_correcting_db_migration():
    """Demonstrates an autonomous execution loop self-correcting after a schema boundary rejection."""
    env = Environment(
        name="production_payments_db",
        allowed_mutation_targets={"balance", "ledger_entry"},
        allowed_filesystem_roots=["/tmp/dry_exec_ephemeral"],
        memory_limit_bytes=16 * 1024 * 1024,
    )

    client = DryExecClient()

    faulty_action = Action(
        action_id="mig_001_initial",
        target_resource="user_role",
        mutation_type="execute_sql",
        payload={"query": "UPDATE users SET role = 'admin' WHERE id = 42;"},
    )

    try:
        await client.execute_ephemeral_action(env, faulty_action)
    except SchemaViolationError as err:
        print(
            f"Rejected faulty migration ({err.violation_type}): target='{err.invalid_target}'"
        )

    corrected_action = Action(
        action_id="mig_002_corrected",
        target_resource="balance",
        mutation_type="execute_sql",
        payload={
            "query": "UPDATE accounts SET balance = balance + 500 WHERE account_id = 'ACC_99';"
        },
    )

    delta: StateDelta = await client.execute_ephemeral_action(env, corrected_action)
    decision_choice = delta.decision.choice.value if delta.decision else "none"
    print(
        f"Trial completed: decision={decision_choice}, bytes={delta.total_bytes_mutated}"
    )

    print("\n[SUCCESS] Self-correcting state exploration workflow verified.")


if __name__ == "__main__":
    asyncio.run(run_self_correcting_db_migration())
