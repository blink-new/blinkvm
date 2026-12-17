"""A Deep Agent whose shell and files live in a BlinkVM sandbox.

    pip install langchain-blinkvm "langchain[anthropic]"
    export BLINK_SANDBOX_API_KEY=odr_...   # https://app.blinkvm.dev
    export ANTHROPIC_API_KEY=...
    python deep_agent.py

Without ANTHROPIC_API_KEY it only exercises the sandbox: no model is called.
"""

import os

from langchain_blinkvm import BlinkVMSandbox

with BlinkVMSandbox.create(lifetime=600) as backend:
    print("sandbox:", backend.id)
    print(backend.execute("python3 --version && uname -sm").output)

    backend.write("/home/user/fib.py", "a, b = 0, 1\nfor _ in range(10):\n    print(a)\n    a, b = b, a + b\n")
    print(backend.execute("python3 /home/user/fib.py").output)

    if os.environ.get("ANTHROPIC_API_KEY"):
        from deepagents import create_deep_agent

        agent = create_deep_agent(
            model="anthropic:claude-sonnet-5-5",
            backend=backend,
            system_prompt="You are a coding assistant. Run code in the sandbox to check your answers.",
        )
        result = agent.invoke(
            {"messages": [{"role": "user", "content": "Write and run a script that prints the first 5 primes."}]}
        )
        print(result["messages"][-1].content)
