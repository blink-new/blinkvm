#!/usr/bin/env python3
"""A sandbox create's environment variables, for the code-interpreter server.

Installed at /usr/local/bin/e2b-envs.py: the guest agent reports a template with a file there as one whose service reads
a create's variables this way, so each create through the E2B-compatible endpoint hands them over (the start hook,
src/frontdoors/e2b/templates.ts startHook). The hook keeps them in a root-only directory on the /dev/shm tmpfs, never
on disk:

  /dev/shm/e2b/envs    name NUL value NUL pairs
  /dev/shm/e2b/tokens  the SHA-256 of each access token the sandbox was handed, one a line

create_envs(token_hash) answers the variables only for a caller presenting one of those hashes (the endpoint passes a
token that opens the sandbox on as its hash), and {} otherwise or when nothing was handed. Run as a command with a hash,
it prints them as JSON.
"""

import json
import os
import stat
import sys

SHM_DIR = "/dev/shm/e2b"
ENVS_FILE = SHM_DIR + "/envs"
TOKENS_FILE = SHM_DIR + "/tokens"
MAX_BYTES = 1 << 20


def _trusted_dir(path, owner_uid):
    """A directory of root's own, mode 0700, not a symlink: nothing another user put in /dev/shm is read."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == owner_uid and stat.S_IMODE(st.st_mode) & 0o077 == 0


def _read(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        return f.read(MAX_BYTES)


def create_envs(token_hash, shm_dir=SHM_DIR, owner_uid=0):
    token_hash = (token_hash or "").strip().lower()
    if not token_hash or not _trusted_dir(shm_dir, owner_uid):
        return {}
    tokens = _read(shm_dir + "/tokens")
    if tokens is None or token_hash not in {t.strip() for t in tokens.decode("ascii", "replace").splitlines()}:
        return {}
    raw = _read(shm_dir + "/envs")
    if not raw:
        return {}
    parts = raw.split(b"\0")
    out = {}
    for i in range(0, len(parts) - 1, 2):
        name = parts[i].decode("utf-8", "replace")
        if name:
            out[name] = parts[i + 1].decode("utf-8", "replace")
    return out


if __name__ == "__main__":
    print(json.dumps(create_envs(sys.argv[1] if len(sys.argv) > 1 else "")))
