from __future__ import annotations

import os
import time
from collections.abc import Iterator

import pytest
from blinkvm import Sandbox

from llama_index.tools.blinkvm import BlinkVMToolSpec

pytestmark = pytest.mark.skipif(
    not (os.environ.get("BLINK_SANDBOX_API_KEY") or os.environ.get("BLINKVM_API_KEY")),
    reason="set BLINK_SANDBOX_API_KEY to run against BlinkVM",
)


@pytest.fixture(scope="module")
def spec() -> Iterator[BlinkVMToolSpec]:
    tools = BlinkVMToolSpec(lifetime=600, metadata={"purpose": "llama-index-tools-blinkvm-tests"})
    try:
        yield tools
    finally:
        tools.close()


def test_run_code_keeps_kernel_state(spec: BlinkVMToolSpec) -> None:
    assert spec.run_code("x = 41") == "(no output)"
    assert "result:\n42" in spec.run_code("x + 1")
    assert "ZeroDivisionError" in spec.run_code("1 / 0")
    assert "hello from js" in spec.run_code("console.log('hello from js')", language="javascript")


def test_run_command(spec: BlinkVMToolSpec) -> None:
    out = spec.run_command("pwd && uname -s")
    assert out.startswith("exit_code: 0\n")
    assert "/home/user" in out and "Linux" in out
    assert spec.run_command("exit 3").startswith("exit_code: 3")


def test_files_round_trip(spec: BlinkVMToolSpec) -> None:
    assert spec.write_file("proj/data.csv", "a,b\n1,2\n") == "wrote 8 bytes to /home/user/proj/data.csv"
    assert spec.read_file("/home/user/proj/data.csv") == "a,b\n1,2\n"
    assert "data.csv" in spec.list_files("proj")
    assert "proj/" in spec.list_files()
    assert spec.read_file("missing.txt") == "error: no such file: /home/user/missing.txt"
    assert "3" in spec.run_code("import pandas as pd\nint(pd.read_csv('/home/user/proj/data.csv').sum().sum())")


def test_pause_and_resume_keep_files_and_kernel(spec: BlinkVMToolSpec) -> None:
    spec.run_code("kept = 'still here'")
    sandbox_id = spec.sandbox_id
    spec.pause()
    assert str(Sandbox.get_info(sandbox_id).state).lower().endswith("paused")
    started = time.monotonic()
    assert "still here" in spec.run_code("kept")
    assert time.monotonic() - started < 60
    assert spec.sandbox_id == sandbox_id
    assert spec.read_file("proj/data.csv") == "a,b\n1,2\n"
