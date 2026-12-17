"""A sandbox agent whose shell runs in a BlinkVM microVM.

pip install blinkvm-openai-agents
export BLINK_SANDBOX_API_KEY=odr_...   # https://app.blinkvm.dev
export OPENAI_API_KEY=...              # omit to run a scripted model instead
python sandbox_agent.py
"""

import asyncio
import os

from agents import RunConfig, Runner
from agents.sandbox import SandboxAgent, SandboxRunConfig
from agents.sandbox.capabilities import Shell
from agents.sandbox.snapshot import NoopSnapshotSpec
from agents.testing import ScriptedModel, assistant_message, function_call

from blinkvm_openai_agents import BlinkVMSandboxClient, BlinkVMSandboxClientOptions


async def main() -> None:
    if os.environ.get("OPENAI_API_KEY"):
        model = None  # the SDK's default OpenAI model
    else:
        model = ScriptedModel(
            [
                [function_call("exec_command", {"cmd": "uname -a && python3 --version"}, call_id="c1")],
                [assistant_message("Ran uname and python3 in the BlinkVM sandbox.")],
            ]
        )
    agent = SandboxAgent(
        name="BlinkVM agent",
        instructions="Use the shell to answer. Show the commands you ran.",
        capabilities=[Shell()],
        **({"model": model} if model else {}),
    )
    result = await Runner.run(
        agent,
        "Which OS and Python version does your sandbox run?",
        run_config=RunConfig(
            sandbox=SandboxRunConfig(
                client=BlinkVMSandboxClient(),
                options=BlinkVMSandboxClientOptions(lifetime_s=600),
                snapshot=NoopSnapshotSpec(),
            ),
        ),
    )
    for item in result.new_items:
        if item.type == "tool_call_output_item":
            print(item.output)
    print(result.final_output)


if __name__ == "__main__":
    asyncio.run(main())
