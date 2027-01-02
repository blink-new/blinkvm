"""Live tests against BlinkVM; they run when BLINK_SANDBOX_API_KEY is set."""

from __future__ import annotations

import io
import os
from pathlib import Path

import pytest
from agents import RunConfig, Runner
from agents.sandbox import SandboxAgent, SandboxRunConfig
from agents.sandbox.capabilities import Shell
from agents.sandbox.snapshot import LocalSnapshotSpec, NoopSnapshotSpec
from agents.testing import ScriptedModel, assistant_message, function_call

from blinkvm_openai_agents import BlinkVMSandboxClient, BlinkVMSandboxClientOptions

pytestmark = [
    pytest.mark.skipif(
        not (os.environ.get("BLINK_SANDBOX_API_KEY") or os.environ.get("BLINKVM_API_KEY")),
        reason="set BLINK_SANDBOX_API_KEY to run against BlinkVM",
    ),
    pytest.mark.timeout(300),
]

OPTIONS = BlinkVMSandboxClientOptions(lifetime_s=600, metadata={"purpose": "blinkvm-openai-agents-tests"})


async def test_session_exec_files_and_cleanup() -> None:
    client = BlinkVMSandboxClient()
    session = await client.create(options=OPTIONS, snapshot=NoopSnapshotSpec())
    try:
        async with session:
            result = await session.exec("echo hello && pwd")
            assert result.ok()
            assert result.stdout.decode().split() == ["hello", "/workspace"]

            await session.write(Path("notes/a.txt"), io.BytesIO(b"alpha"))
            assert (await session.read(Path("notes/a.txt"))).read() == b"alpha"
            assert (await session.exec("cat notes/a.txt")).stdout == b"alpha"

            failed = await session.exec("exit 7")
            assert failed.exit_code == 7
            assert await session.running()
    finally:
        await client.delete(session)
    assert not await session._inner.running()


async def test_resume_after_delete_restores_the_workspace(tmp_path: Path) -> None:
    client = BlinkVMSandboxClient()
    snapshot = LocalSnapshotSpec(base_path=tmp_path)
    first = await client.create(options=OPTIONS, snapshot=snapshot)
    async with first:
        await first.write(Path("keep.txt"), io.BytesIO(b"kept across sandboxes"))
        old_id = first.state.sandbox_id
    await client.delete(first)

    saved = client.deserialize_session_state(client.serialize_session_state(first.state))
    second = await client.resume(saved)
    try:
        async with second:
            assert second.state.sandbox_id != old_id
            assert (await second.read(Path("keep.txt"))).read() == b"kept across sandboxes"
    finally:
        await client.delete(second)


async def test_runner_runs_the_shell_tool_in_blinkvm() -> None:
    model = ScriptedModel(
        [
            [function_call("exec_command", {"cmd": "uname -s && python3 -c 'print(6*7)'"}, call_id="c1")],
            [assistant_message("done")],
        ]
    )
    agent = SandboxAgent(name="BlinkVM test", model=model, capabilities=[Shell()])
    result = await Runner.run(
        agent,
        "Run the command.",
        run_config=RunConfig(
            tracing_disabled=True,
            sandbox=SandboxRunConfig(client=BlinkVMSandboxClient(), options=OPTIONS, snapshot=NoopSnapshotSpec()),
        ),
    )
    model.assert_complete()
    outputs = " ".join(str(item.output) for item in result.new_items if item.type == "tool_call_output_item")
    assert "Linux" in outputs
    assert "42" in outputs


async def test_resume_reattaches_to_a_live_sandbox() -> None:
    client = BlinkVMSandboxClient()
    first = await client.create(options=OPTIONS, snapshot=NoopSnapshotSpec())
    try:
        await first.start()
        await first.write(Path("live.txt"), io.BytesIO(b"same vm"))
        saved = client.deserialize_session_state(client.serialize_session_state(first.state))

        second = await client.resume(saved)
        await second.start()
        assert second.state.sandbox_id == first.state.sandbox_id
        assert (await second.read(Path("live.txt"))).read() == b"same vm"
    finally:
        await client.delete(first)
