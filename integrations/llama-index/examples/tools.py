"""Call each BlinkVM tool directly, then hand the tools to a LlamaIndex agent.

    pip install llama-index-tools-blinkvm llama-index-llms-anthropic
    export BLINK_SANDBOX_API_KEY=odr_...   # https://app.blinkvm.dev
    export ANTHROPIC_API_KEY=...
    python tools.py

Without ANTHROPIC_API_KEY it only exercises the tools: no model is called.
"""

import asyncio
import os

from llama_index.tools.blinkvm import BlinkVMToolSpec


async def main() -> None:
    with BlinkVMToolSpec(lifetime=600) as spec:
        print(spec.run_command("python3 --version && uname -sm"))
        print(spec.write_file("fib.py", "a, b = 0, 1\nfor _ in range(10):\n    print(a)\n    a, b = b, a + b\n"))
        print(spec.run_command("python3 fib.py"))
        print(spec.run_code("import statistics\nstatistics.mean([1, 2, 3, 4])"))
        print("sandbox:", spec.sandbox_id)

        if os.environ.get("ANTHROPIC_API_KEY"):
            from llama_index.core.agent.workflow import FunctionAgent
            from llama_index.llms.anthropic import Anthropic

            agent = FunctionAgent(
                tools=spec.to_tool_list(),
                llm=Anthropic(model="claude-sonnet-5-5"),
                system_prompt="You are a coding assistant. Run code in the sandbox to check your answers.",
            )
            print(await agent.run("What is the 30th Fibonacci number? Compute it in the sandbox."))


asyncio.run(main())
