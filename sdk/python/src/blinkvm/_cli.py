"""Entry point for the CLI shipped in platform wheels: runs the bundled native binary with the same arguments."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def binary() -> str:
    override = os.environ.get("BLINK_SANDBOX_BINARY")
    if override:
        return override
    exe = ".exe" if sys.platform == "win32" else ""
    for p in sorted((Path(__file__).parent / "bin").glob(f"*{exe}")):
        if p.is_file():
            return str(p)
    sys.stderr.write(
        "The CLI binary is not in this install (a wheel for your platform was not available).\n"
        "Set BLINK_SANDBOX_BINARY to a CLI binary, or use the Python SDK directly.\n"
    )
    raise SystemExit(1)


def main() -> None:
    path = binary()
    if sys.platform == "win32":
        raise SystemExit(subprocess.call([path, *sys.argv[1:]]))
    os.execv(path, [path, *sys.argv[1:]])
