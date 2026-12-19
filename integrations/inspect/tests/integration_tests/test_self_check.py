"""Inspect's portable sandbox conformance checks, run live against BlinkVM.

They run when BLINK_SANDBOX_API_KEY is set. Each config shares one sandbox across its checks, deleted at the end:
`root` is BlinkVM's default image, where commands run as root as in Inspect's Docker default; `nonroot` is a
Dockerfile whose final `USER` is not root, so file permissions apply.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
import pytest_asyncio
from inspect_ai.util import SandboxEnvironment

# The checks are plain test functions in inspect_ai: importing them makes pytest collect them here.
from inspect_ai.util._sandbox.self_check import *  # noqa: F403

from inspect_blinkvm import BlinkVMSandboxEnvironment

pytestmark = [
    pytest.mark.skipif(
        not (os.environ.get("BLINK_SANDBOX_API_KEY") or os.environ.get("BLINKVM_API_KEY")),
        reason="set BLINK_SANDBOX_API_KEY to run against BlinkVM",
    ),
    pytest.mark.asyncio(loop_scope="module"),
    pytest.mark.timeout(600),
]

CONFIGS = {
    "root": None,
    "nonroot": str(Path(__file__).parent / "nonroot" / "Dockerfile"),
}

# As Inspect's own Docker run of these checks: root reads and writes files whatever their permission bits.
ROOT_XFAILS = {
    "test_write_text_file_without_permissions": "root can overwrite a read-only file",
    "test_write_binary_file_without_permissions": "root can overwrite a read-only file",
    "test_read_file_not_allowed": "root can read files without read bits",
}


@pytest_asyncio.fixture(scope="module", loop_scope="module", params=list(CONFIGS))
async def _environment(request: pytest.FixtureRequest) -> AsyncIterator[tuple[str, SandboxEnvironment]]:
    config = CONFIGS[request.param]
    task = f"inspect-blinkvm-self-check-{request.param}"
    await BlinkVMSandboxEnvironment.task_init(task, config)
    envs = await BlinkVMSandboxEnvironment.sample_init(task, config, {"__sample_id__": "self-check"})
    try:
        yield request.param, envs["default"]
    finally:
        await BlinkVMSandboxEnvironment.sample_cleanup(task, config, envs, False)
        await BlinkVMSandboxEnvironment.task_cleanup(task, config, cleanup=True)


@pytest.fixture
def sandbox_env(request: pytest.FixtureRequest, _environment: tuple[str, SandboxEnvironment]) -> SandboxEnvironment:
    name, env = _environment
    reason = ROOT_XFAILS.get(request.node.originalname) if name == "root" else None
    if reason:
        request.node.add_marker(pytest.mark.xfail(reason=reason, strict=True))
    return env
