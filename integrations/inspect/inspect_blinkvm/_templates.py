"""Build BlinkVM templates from Dockerfiles and images, named by a hash of what goes into them.

A template is built once per distinct input: the Dockerfile text, every file of its build context that
`.dockerignore` keeps, and the base image. Later runs (and other samples of the same run) find the template by
name and start from it without building again.
"""

from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import io
import os
import re
import tarfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

TEMPLATE_PREFIX = "inspect-"
DEFAULT_API_URL = "https://api.blinkvm.dev"
BUILD_TIMEOUT = 30 * 60
"""Seconds a template build may take before the sample fails."""
POLL_INTERVAL = 3.0
DOCKERFILE_IN_CONTEXT = ".inspect-blinkvm.Dockerfile"
"""Where the Dockerfile goes in the uploaded build context."""

_FROM = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)
_USER = re.compile(r"^\s*USER\s+(\S+)", re.IGNORECASE)
_ROOT_USERS = {"root", "0", "root:root", "0:0"}

_locks: dict[str, asyncio.Lock] = {}
_transport: httpx.AsyncBaseTransport | None = None
"""The HTTP transport for template calls; tests set a mock one."""


@dataclass(frozen=True)
class BuiltTemplate:
    """A ready template and the user its commands run as by default."""

    name: str
    user: str | None
    """The Dockerfile's final `USER`, when it is not root; None for root or the base image's user."""


def _connection() -> tuple[str, dict[str, str]]:
    """The API base URL and auth header, from the same variables the `blinkvm` SDK reads."""
    if key := os.environ.get("BLINK_SANDBOX_API_KEY"):
        url = os.environ.get("BLINK_SANDBOX_URL")
    elif key := os.environ.get("BLINKVM_API_KEY"):
        url = os.environ.get("BLINKVM_API_URL")
    else:
        raise RuntimeError("Set BLINK_SANDBOX_API_KEY to a BlinkVM API key (https://app.blinkvm.dev).")
    base = re.sub(r"/v1/?$", "", (url or DEFAULT_API_URL).rstrip("/"))
    return base, {"Authorization": f"Bearer {key}"}


def final_user(dockerfile: str) -> str | None:
    """The user the final stage runs as: its own last `USER`, else that of the stage it starts `FROM`."""
    stages: list[dict[str, str | None]] = []
    for line in dockerfile.splitlines():
        if m := _FROM.match(line):
            stages.append({"from": m.group(1).lower(), "name": (m.group(2) or "").lower() or None, "user": None})
        elif (u := _USER.match(line)) and stages:
            stages[-1]["user"] = u.group(1)

    def user_of(index: int, depth: int = 0) -> str | None:
        if index < 0 or depth > len(stages):
            return None
        stage = stages[index]
        if stage["user"]:
            return stage["user"]
        parent = next((j for j in range(index) if stages[j]["name"] == stage["from"]), -1)
        return user_of(parent, depth + 1)

    user = user_of(len(stages) - 1) if stages else None
    return None if user is None or user.lower() in _ROOT_USERS else user


def prepare_dockerfile(dockerfile: str) -> tuple[str, str | None]:
    """The Dockerfile BlinkVM builds and the default exec user.

    A BlinkVM template's image ends as root, so a final non-root `USER` moves from the image to the commands:
    the Dockerfile gets a trailing `USER root` and commands run as that user unless they name another.
    """
    user = final_user(dockerfile)
    text = dockerfile.rstrip() + "\n"
    if user is not None:
        text += "USER root\n"
    return text, user


def _ignore_patterns(context: Path) -> list[str]:
    path = context / ".dockerignore"
    if not path.is_file():
        return []
    patterns = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            patterns.append(line.lstrip("/").rstrip("/") if not line.startswith("!") else "!" + line[1:].strip("/"))
    return patterns


def _ignored(rel: str, patterns: list[str]) -> bool:
    """Whether `.dockerignore` drops `rel`: the last matching pattern decides, `!` keeps."""
    ignored = False
    for pattern in patterns:
        negate = pattern.startswith("!")
        body = pattern[1:] if negate else pattern
        body = body.replace("**/", "*").replace("/**", "/*")
        if fnmatch.fnmatchcase(rel, body) or any(
            fnmatch.fnmatchcase(rel[:i], body) for i in range(len(rel)) if rel[i] == "/"
        ):
            ignored = not negate
    return ignored


def context_files(context: Path) -> list[tuple[str, Path]]:
    """The build context's files that `.dockerignore` keeps, as (relative path, path), sorted."""
    patterns = _ignore_patterns(context)
    files: list[tuple[str, Path]] = []
    for root, dirs, names in os.walk(context):
        rel_root = os.path.relpath(root, context)
        rel_root = "" if rel_root == "." else rel_root.replace(os.sep, "/") + "/"
        dirs[:] = sorted(d for d in dirs if not _ignored(rel_root + d, patterns))
        for name in sorted(names):
            rel = rel_root + name
            path = Path(root) / name
            if not _ignored(rel, patterns) and (path.is_file() or path.is_symlink()):
                files.append((rel, path))
    return sorted(files)


def _digest(parts: list[bytes]) -> str:
    h = hashlib.sha256()
    for part in parts:
        h.update(len(part).to_bytes(8, "big"))
        h.update(part)
    return h.hexdigest()[:16]


def dockerfile_template_name(dockerfile: str, files: list[tuple[str, Path]]) -> str:
    """The template name for a Dockerfile and its build context: a hash of both."""
    parts = [b"dockerfile", dockerfile.encode()]
    for rel, path in files:
        mode = path.lstat().st_mode
        content = os.readlink(path).encode() if path.is_symlink() else path.read_bytes()
        parts += [rel.encode(), str(mode & 0o111).encode(), content]
    return TEMPLATE_PREFIX + _digest(parts)


def image_template_name(image: str) -> str:
    """The template name for a base image."""
    return TEMPLATE_PREFIX + _digest([b"image", image.encode()])


def context_archive(dockerfile: str, files: list[tuple[str, Path]]) -> bytes:
    """A `.tar.gz` of the build context, with the Dockerfile BlinkVM builds at `DOCKERFILE_IN_CONTEXT`."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:

        def owned_by_root(info: tarfile.TarInfo) -> tarfile.TarInfo:
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            return info

        for rel, path in files:
            tar.add(path, arcname=rel, recursive=False, filter=owned_by_root)
        data = dockerfile.encode()
        info = tarfile.TarInfo(DOCKERFILE_IN_CONTEXT)
        info.size = len(data)
        info.mtime = int(time.time())
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class TemplateBuildError(RuntimeError):
    """A template build failed; the message has BlinkVM's error and the end of the build log."""


async def _status(client: httpx.AsyncClient, name: str) -> dict[str, Any] | None:
    res = await client.get(f"/v1/templates/{name}")
    if res.status_code == 404:
        return None
    res.raise_for_status()
    return res.json()


async def _wait(client: httpx.AsyncClient, name: str, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while True:
        status = await _status(client, name)
        state = (status or {}).get("status")
        if state == "ready":
            return
        if state == "failed" or status is None:
            raise TemplateBuildError(await _failure(client, name, status))
        if time.monotonic() > deadline:
            raise TemplateBuildError(f"template {name} was still building after {int(timeout)} seconds")
        await asyncio.sleep(POLL_INTERVAL)


async def _failure(client: httpx.AsyncClient, name: str, status: dict[str, Any] | None) -> str:
    error = (status or {}).get("error") or "the build failed"
    try:
        res = await client.get(f"/v1/templates/{name}/logs")
        lines = res.json().get("logs", []) if res.is_success else []
    except (httpx.HTTPError, ValueError):
        lines = []
    tail = "\n".join(str(line) for line in lines[-20:])
    return f"BlinkVM template {name}: {error}" + (f"\n{tail}" if tail else "")


async def _build(name: str, body: dict[str, Any], archive: bytes | None, timeout: float) -> None:
    base, headers = _connection()
    http_timeout = httpx.Timeout(120, connect=15)
    async with httpx.AsyncClient(base_url=base, headers=headers, timeout=http_timeout, transport=_transport) as client:
        status = await _status(client, name)
        if status is not None and status.get("status") == "ready":
            return
        if status is None or status.get("status") == "failed":
            if archive is not None:
                res = await client.post("/v1/templates/uploads", json={})
                res.raise_for_status()
                upload = res.json()
                # The presigned URL carries its own authorization: the API key never goes to it.
                async with httpx.AsyncClient(timeout=httpx.Timeout(300, connect=15), transport=_transport) as storage:
                    put = await storage.put(upload["url"], content=archive)
                if put.status_code >= 400:
                    raise TemplateBuildError(f"uploading the build context failed: HTTP {put.status_code}")
                body = {**body, "contextUploadId": upload["uploadId"], "dockerfilePath": DOCKERFILE_IN_CONTEXT}
            res = await client.post("/v1/templates", json={"name": name, **body})
            if res.status_code >= 400:
                raise TemplateBuildError(f"BlinkVM template {name}: HTTP {res.status_code} {res.text[:500]}")
        await _wait(client, name, timeout)


async def _build_once(name: str, body: dict[str, Any], archive: bytes | None, timeout: float) -> None:
    lock = _locks.setdefault(name, asyncio.Lock())
    async with lock:
        await _build(name, body, archive, timeout)


async def template_for_dockerfile(
    dockerfile_path: str | Path,
    context: str | Path | None = None,
    *,
    timeout: float = BUILD_TIMEOUT,
) -> BuiltTemplate:
    """Build (or find) the template for a Dockerfile; its build context defaults to the Dockerfile's folder."""
    dockerfile_path = Path(dockerfile_path)
    context = Path(context) if context is not None else dockerfile_path.parent
    text, user = prepare_dockerfile(dockerfile_path.read_text(encoding="utf-8"))
    files = await asyncio.to_thread(context_files, context)
    name = await asyncio.to_thread(dockerfile_template_name, text, files)
    archive = await asyncio.to_thread(context_archive, text, files)
    await _build_once(name, {}, archive, timeout)
    return BuiltTemplate(name, user)


async def template_for_image(image: str, *, timeout: float = BUILD_TIMEOUT) -> BuiltTemplate:
    """Build (or find) the template for a base image."""
    name = image_template_name(image)
    await _build_once(name, {"dockerfile": f"FROM {image}\n"}, None, timeout)
    return BuiltTemplate(name, None)
