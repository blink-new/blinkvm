"""Live tests against BlinkVM; they run when BLINK_SANDBOX_API_KEY is set.

verifiers' own runtime contract suite also runs against this backend:

    pytest tests/unit/test_runtimes.py --runtime '{"type": "custom", "import_path": "verifiers_blinkvm.BlinkVMBackend"}'
"""

from __future__ import annotations

import asyncio
import contextlib
import os

import pytest
from pydantic import TypeAdapter
from verifiers.v1.errors import SandboxError
from verifiers.v1.runtimes import RuntimeConfig, provision_runtime

pytestmark = [
    pytest.mark.skipif(
        not (os.environ.get("BLINK_SANDBOX_API_KEY") or os.environ.get("BLINKVM_API_KEY")),
        reason="set BLINK_SANDBOX_API_KEY to run against BlinkVM",
    ),
    pytest.mark.timeout(600),
]

PYTHON = ["sh", "-c", 'exec "$(command -v python3 || command -v python)" "$@"', "py"]


def config(**fields: object) -> RuntimeConfig:
    return TypeAdapter(RuntimeConfig).validate_python(
        {
            "type": "custom",
            "import_path": "verifiers_blinkvm.BlinkVMBackend",
            "lifetime": 600,
            "metadata": {"purpose": "verifiers-blinkvm-tests"},
            **fields,
        }
    )


async def test_commands_files_users_and_background() -> None:
    async with provision_runtime(config()) as view:
        result = await view.run(["sh", "-c", 'echo "$G"; pwd; id -un; echo e >&2; exit 3'], {"G": "hi"})
        assert (result.exit_code, result.stdout.split(), result.stderr.strip()) == (3, ["hi", "/app", "root"], "e")
        assert (await view.run(["no-such-program"], {})).exit_code == 127
        assert (await view.run(["sh", "-c", "kill -TERM $$"], {})).exit_code == 143

        process = await view.exec(["sh", "-c", 'read line; echo "got $line"; exit 4'], {})
        await process.write(b"ping\n")
        assert b"".join([c async for c in process.stdout]).strip() == b"got ping"
        assert await process.wait() == 4

        data = bytes(range(256)) * 64
        await view.write("nested/data.bin", data)
        assert await view.read("/app/nested/data.bin") == data
        with pytest.raises(SandboxError):
            await view.read("nested/data.bin", max_bytes=10)

        nobody = view.with_user("nobody")
        assert (await nobody.run(["id", "-un"], {})).stdout.strip() == "nobody"
        with pytest.raises(SandboxError):
            await nobody.write("/root/denied.txt", b"x")

        await view.run_background(["sh", "-c", "echo up; sleep 600"], {}, "bg.log")
        async with asyncio.timeout(60):
            while True:
                with contextlib.suppress(SandboxError):
                    if (await view.read("bg.log")).strip() == b"up":
                        break
                await asyncio.sleep(0.5)
    await view.backend.verify_stopped()


async def test_network_policy_applies_after_setup() -> None:
    probe = (
        "import sys, urllib.request\n"
        "try:\n"
        "    urllib.request.urlopen(sys.argv[1], timeout=10)\n"
        "    print('ok')\n"
        "except Exception:\n"
        "    print('denied')\n"
    )

    async with provision_runtime(config(allow=["pypi.org"])) as view:

        async def reach(url: str) -> str:
            return (await view.run([*PYTHON, "-c", probe, url], {})).stdout.strip()

        assert await reach("https://example.com") == "ok"
        await view.backend.prepare_execution([])
        assert await reach("https://pypi.org/simple/") == "ok"
        assert await reach("https://example.com") == "denied"
        await view.backend.prepare_execution(None)
        assert await reach("https://example.com") == "ok"
