"""3-line autonomous execution loop with dry-exec."""

import asyncio

from dry_exec import Agent


async def main():
    agent = Agent(task="Migrate user accounts to active status")

    result = await agent.run()
    print(
        f"Autonomous loop complete: success={result.success}, trials={result.trials_conducted}"
    )


if __name__ == "__main__":
    asyncio.run(main())
