"""Verification suite for production-ready example workflows."""

import pytest

import dry_exec.client
from examples.api_payment_exploration import run_api_payment_exploration
from examples.type_safe_db_migration import run_self_correcting_db_migration

pytestmark = pytest.mark.skipif(
    dry_exec.client._dry_exec_ffi is None,
    reason="Requires compiled native _dry_exec_ffi extension",
)


@pytest.mark.asyncio
async def test_example_type_safe_db_migration():
    """Verify example workflow 1 executes and self-corrects without error."""
    await run_self_correcting_db_migration()


@pytest.mark.asyncio
async def test_example_api_payment_exploration():
    """Verify example workflow 2 executes deterministic network proxy interception."""
    await run_api_payment_exploration()


@pytest.mark.asyncio
async def test_example_quickstart():
    """Verify getting started quickstart example executes without error."""
    from examples.getting_started.quickstart import main as quickstart_main

    await quickstart_main()


def test_example_langchain_tool():
    """Verify LangChain tool wrapper executes within ephemeral boundary."""
    from examples.integrations.langchain_tool import DryExecLangChainTool

    tool = DryExecLangChainTool()
    receipt = tool._run(
        action_id="act_lc_test",
        target_resource="database",
        mutation_type="schema_migration",
        payload={"query": "ALTER TABLE test;"},
    )
    assert "Dry-run executed successfully" in receipt


@pytest.mark.asyncio
async def test_example_native_agent(monkeypatch):
    """Verify native agent loop example executes and self-corrects successfully."""
    from examples.getting_started.native_agent import main as native_agent_main

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    await native_agent_main()
