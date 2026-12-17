"""LangChain / LangGraph with a sandbox as a tool.  pip install langchain langgraph langchain-anthropic ./sdk/python"""
from langchain_anthropic import ChatAnthropic
from langchain_core.tools import tool
from langgraph.prebuilt import create_react_agent

from blinkvm import SandboxClient

sbx = SandboxClient().create(ttl_seconds=1800)


@tool
def run_command(command: str) -> str:
    """Run a bash command in an isolated Linux sandbox and return exit code, stdout and stderr."""
    r = sbx.exec(command, timeout_ms=120_000)
    return f"exit {r.exit_code}\n{r.stdout[-20000:]}\n{r.stderr[-5000:]}"


try:
    agent = create_react_agent(ChatAnthropic(model="claude-opus-5-5"), [run_command])
    out = agent.invoke({"messages": [("user", "How many lines does /etc/passwd have in the sandbox?")]})
    print(out["messages"][-1].content)
finally:
    sbx.delete()
