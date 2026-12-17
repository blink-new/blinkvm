"""OpenAI Agents SDK with a sandbox as a tool.  pip install openai-agents ./sdk/python"""
from agents import Agent, Runner, function_tool

from blinkvm import SandboxClient

sbx = SandboxClient().create(ttl_seconds=1800)


@function_tool
def run_command(command: str) -> str:
    """Run a bash command in an isolated Linux sandbox and return exit code, stdout and stderr."""
    r = sbx.exec(command, timeout_ms=120_000)
    return f"exit {r.exit_code}\n{r.stdout[-20000:]}\n{r.stderr[-5000:]}"


@function_tool
def write_file(path: str, content: str) -> str:
    """Write a text file in the sandbox."""
    return str(sbx.files.write(path, content))


try:
    agent = Agent(name="coder", instructions="Solve tasks by writing and running code in the sandbox.",
                  tools=[run_command, write_file])
    print(Runner.run_sync(agent, "Compute the SHA-256 of the string 'sandbox' with Python and print it.").final_output)
finally:
    sbx.delete()
