"""Templates in code: ``Template().from_image("python:3.12").apt_install(["git"]).run_cmd("pip install uv")``, then
``Template.build(t, "my-template")``. The builder writes a Dockerfile (and a build context for copied files), and
BlinkVM's template builder builds it; ``Sandbox.create("my-template")`` starts from it."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import re
import shlex
import tarfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Pattern, Sequence, Tuple, Union

import httpx

from ._client import SandboxError
from ._errors import BuildException, FileUploadException, TemplateException, api_entries, map_error
from ._sandbox import _Http, _resolve

START_HOOK_PATH = "/etc/e2b/start"


# ----------------------------------------------------------------------------------------------------------------------
# Ready checks and the start hook
# ----------------------------------------------------------------------------------------------------------------------


@dataclass
class ReadyCmd:
    """How the template's service is known to be ready."""
    port: Optional[int] = None
    url: Optional[str] = None
    cmd: Optional[str] = None

    def get_cmd(self) -> str:
        return ready_command(self)


def wait_for_port(port: int) -> ReadyCmd:
    return ReadyCmd(port=port)


def wait_for_url(url: str, status_code: int = 200) -> ReadyCmd:
    if status_code == 200:
        return ReadyCmd(url=url)
    return ReadyCmd(cmd=f'[ "$(curl -s -o /dev/null -w \'%{{http_code}}\' {shlex.quote(url)})" = "{status_code}" ]')


def wait_for_process(name: str) -> ReadyCmd:
    return ReadyCmd(cmd=f"pgrep {shlex.quote(name)} >/dev/null")


def wait_for_file(path: str) -> ReadyCmd:
    return ReadyCmd(cmd=f"[ -f {shlex.quote(path)} ]")


def wait_for_timeout(ms: int) -> ReadyCmd:
    return ReadyCmd(cmd=f"sleep {max(0, ms) / 1000}")


def ready_command(r: Optional[ReadyCmd]) -> str:
    if r is None:
        return "true"
    if r.port is not None:
        p = int(r.port)
        return (f"(command -v bash >/dev/null && bash -c 'echo > /dev/tcp/127.0.0.1/{p}') 2>/dev/null || "
                f"(command -v nc >/dev/null && nc -z 127.0.0.1 {p}) || (command -v ss >/dev/null && ss -ltn | grep -q ':{p} ')")
    if r.url is not None:
        u = shlex.quote(r.url)
        return (f"(command -v curl >/dev/null && curl -fsS -o /dev/null --max-time 2 {u}) || "
                f"(command -v wget >/dev/null && wget -q -O /dev/null -T 2 {u})")
    return r.cmd or "true"


def start_hook_script(start_cmd: Optional[str], ready: Optional[ReadyCmd], user: str = "root") -> str:
    def run(c: str) -> str:
        return f"sh -c {shlex.quote(c)}" if user == "root" else f"su -s /bin/sh {shlex.quote(user)} -c {shlex.quote(c)}"
    start = (
        f'if ! running; then rm -f /run/e2b-golden-started; __odr_dfl=; [ ! -e /run/odr-default-signals ] || __odr_dfl=\'/usr/local/bin/blink-guest default-signals\'; setsid $__odr_dfl {run(start_cmd)} >/var/log/blinkvm-start.log 2>&1 </dev/null & echo $! > "$pidf"; cat /proc/sys/kernel/random/boot_id > /run/e2b-start.boot 2>/dev/null || true; fi'
        if start_cmd else ":"
    )
    return f"""#!/bin/sh
# BlinkVM start hook: starts the template's service once per boot, then returns when its ready check passes.
pidf=/run/e2b-start.pid
__odr_boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
running() {{ if [ -n "$__odr_boot" ] && [ "$(cat /run/e2b-start.boot 2>/dev/null)" != "$__odr_boot" ]; then return 1; fi; p=$(cat "$pidf" 2>/dev/null) || return 1; kill -0 "$p" 2>/dev/null || return 1; st=$(cat "/proc/$p/stat" 2>/dev/null) || return 0; st=${{st##*) }}; [ "${{st%% *}}" != Z ]; }}
cd "$(cat /etc/e2b/workdir 2>/dev/null || echo /)" 2>/dev/null || cd /
{start}
if [ -e /run/e2b-golden-started ] && [ -n "$__odr_boot" ] && [ "$(cat /run/e2b-start.boot 2>/dev/null)" = "$__odr_boot" ]; then exit 0; fi
i=0
until {run(ready_command(ready))} >/dev/null 2>&1; do
  i=$((i+1))
  if [ "$i" -ge 600 ]; then echo "the ready check did not pass in 120 s" >&2; tail -n 20 /var/log/blinkvm-start.log >&2 2>/dev/null; exit 1; fi
  sleep 0.2
done
"""


def final_stage_user(dockerfile: str) -> Optional[str]:
    """The user the final stage runs as, where the Dockerfile says: its own last USER, else the user of the stage it
    starts FROM. None when it is the base image's."""
    import re
    stages: List[Dict[str, Optional[str]]] = []
    for line in dockerfile.splitlines():
        m = re.match(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", line, re.I)
        if m:
            stages.append({"from": m.group(1).lower(), "name": (m.group(2) or "").lower() or None, "user": None})
            continue
        u = re.match(r"^\s*USER\s+(\S+)", line, re.I)
        if u and stages:
            stages[-1]["user"] = u.group(1)

    def user_of(i: int, depth: int = 0) -> Optional[str]:
        if i < 0 or depth > len(stages):
            return None
        st = stages[i]
        if st["user"]:
            return st["user"]
        parent = next((j for j in range(i) if stages[j]["name"] == st["from"]), -1)
        return user_of(parent, depth + 1) if parent >= 0 else None
    return user_of(len(stages) - 1) if stages else None


def with_start_hook(dockerfile: str, start_cmd: Optional[str], ready: Optional[ReadyCmd],
                    user: Optional[str] = None) -> str:
    # A microVM template's image ends as root (its builder refuses another final user): the image's last USER, unless
    # `user` names one, is the user the start command runs as instead.
    last = final_stage_user(dockerfile)
    start_user = user or (last if last and last != "0" else "root")
    b64 = base64.b64encode(start_hook_script(start_cmd, ready, start_user).encode()).decode()
    return (dockerfile.rstrip() + "\nUSER root\n"
            f"RUN mkdir -p /etc/e2b && printf '%s' '{b64}' | base64 -d > {START_HOOK_PATH} && chmod 755 {START_HOOK_PATH}"
            " && (pwd > /etc/e2b/workdir || true)\n")


# ----------------------------------------------------------------------------------------------------------------------
# Builder
# ----------------------------------------------------------------------------------------------------------------------


@dataclass
class LogEntry:
    timestamp: datetime
    level: str
    message: str

    def __str__(self) -> str:
        return f"[{self.timestamp.isoformat()}] {self.level.upper()} {self.message}"


def default_build_logger(min_level: str = "info") -> Callable[[LogEntry], None]:
    order = ["debug", "info", "warn", "error"]

    def log(e: LogEntry) -> None:
        if order.index(e.level) >= order.index(min_level):
            print(str(e))
    return log


@dataclass
class BuildInfo:
    alias: str
    name: str
    template_id: str
    build_id: str
    tags: List[str] = field(default_factory=list)
    #: The sandbox the build runs in (a failed build leaves it, failed: ``Sandbox.kill(build_sandbox_id)`` removes it).
    build_sandbox_id: Optional[str] = None


def _list(x: Union[str, List[str]]) -> List[str]:
    return x if isinstance(x, list) else [x]


@dataclass(frozen=True)
class _IgnoreRule:
    re: Pattern[str]
    dir_only: bool
    negated: bool


def _glob_to_regex(pat: str, anchored: bool) -> Pattern[str]:
    if pat == "**":
        return re.compile("^.*$" if anchored else "(?:^|/).*$")
    body: List[str] = []
    i = 0
    n = len(pat)
    while i < n:
        if pat.startswith("**/", i) and (i == 0 or pat[i - 1] == "/"):
            body.append("(?:.*/)?")
            i += 3
            while pat.startswith("**/", i):
                i += 3
            continue
        if pat[i:] == "/**" and i > 0:
            body.append("/.*")
            i += 3
            continue
        ch = pat[i]
        if ch == "\\" and i + 1 < n:
            body.append(re.escape(pat[i + 1]))
            i += 2
            continue
        if ch == "*" and i + 1 < n and pat[i + 1] == "*":
            # Gitignore treats `**` inside a segment (e.g. `src/**.json`) as a single-segment wildcard.
            body.append("[^/]*")
            i += 2
            continue
        if ch == "*":
            body.append("[^/]*")
            i += 1
            continue
        if ch == "?":
            body.append("[^/]")
            i += 1
            continue
        if ch == "[":
            j = i + 1
            neg = False
            if j < n and pat[j] in ("!", "^"):
                neg = True
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                if pat[j] == "\\" and j + 1 < n:
                    j += 2
                else:
                    j += 1
            if j < n and pat[j] == "]":
                inner = pat[i + 1 + (1 if neg else 0):j]
                cls = f"[^/{inner}]" if neg else f"(?!/)[{inner}]"
                try:
                    re.compile(cls)
                    body.append(cls)
                    i = j + 1
                    continue
                except re.error:
                    pass
        body.append(re.escape(ch))
        i += 1
    expr = f"^{''.join(body)}$" if anchored else f"(?:^|/){''.join(body)}$"
    return re.compile(expr)


def _compile_ignore_rule(raw: str) -> Optional[_IgnoreRule]:
    s = raw.rstrip("\r")
    while s.endswith(" ") and not s.endswith("\\ "):
        s = s[:-1]
    if not s or s.startswith("#"):
        return None
    negated = False
    if s.startswith("!"):
        negated = True
        s = s[1:]
    dir_only = False
    while s.endswith("/") and not s.endswith("\\/"):
        dir_only = True
        s = s[:-1]
    if not s:
        return None
    anchored = False
    if s.startswith("./"):
        anchored = True
        s = s[2:]
    elif s.startswith("/"):
        anchored = True
        s = s[1:]
    if not s:
        return None
    if "/" in s:
        anchored = True
    return _IgnoreRule(re=_glob_to_regex(s, anchored), dir_only=dir_only, negated=negated)


def _normalize_rel_path(rel_path: str) -> str:
    p = rel_path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    p = p.strip("/")
    return "" if p == "." else p


def _match_ignore_rules(rules: Sequence[_IgnoreRule], path: str, is_dir: bool) -> bool:
    ignored = False
    for r in rules:
        if r.dir_only and not is_dir:
            continue
        if r.re.search(path) is not None:
            ignored = not r.negated
    return ignored


def _create_ignore_matcher(patterns: Sequence[str]) -> Callable[[str, bool], bool]:
    rules = [r for raw in patterns if (r := _compile_ignore_rule(raw)) is not None]
    if not rules:
        return lambda _rel, _is_dir: False

    def ignores(rel_path: str, is_dir: bool) -> bool:
        rel = _normalize_rel_path(rel_path)
        if not rel:
            return False
        parts = rel.split("/")
        for k in range(1, len(parts)):
            if _match_ignore_rules(rules, "/".join(parts[:k]), True):
                return True
        return _match_ignore_rules(rules, rel, is_dir)

    return ignores


class Template:
    """A template builder. ``Template()`` or ``Template(file_context_path=".")``."""

    def __init__(self, file_context_path: Optional[str] = None, file_ignore_patterns: Optional[List[str]] = None) -> None:
        self._ctx = os.path.abspath(file_context_path or ".")
        self._ignore = file_ignore_patterns or []
        self._from: Dict[str, str] = {}
        self._steps: List[Dict[str, Any]] = []
        self._start: Optional[str] = None
        self._ready: Optional[ReadyCmd] = None
        self._no_cache = False

    # bases
    def from_image(self, image: str, username: Optional[str] = None, password: Optional[str] = None) -> "Template":
        self._from = {"image": image}
        return self

    def from_debian_image(self, variant: str = "stable") -> "Template":
        return self.from_image(f"debian:{variant}")

    def from_ubuntu_image(self, variant: str = "latest") -> "Template":
        return self.from_image(f"ubuntu:{variant}")

    def from_alpine_image(self, variant: str = "latest") -> "Template":
        return self.from_image(f"alpine:{variant}")

    def from_fedora_image(self, variant: str = "latest") -> "Template":
        return self.from_image(f"fedora:{variant}")

    def from_python_image(self, version: str = "3") -> "Template":
        return self.from_image(f"python:{version}")

    def from_node_image(self, variant: str = "lts") -> "Template":
        return self.from_image(f"node:{variant}")

    def from_bun_image(self, variant: str = "latest") -> "Template":
        return self.from_image(f"oven/bun:{variant}")

    def from_base_image(self) -> "Template":
        return self.from_template("default")

    def from_template(self, template: str) -> "Template":
        self._from = {"template": "default" if template in ("base", "default") else template}
        return self

    def from_dockerfile(self, content_or_path: str) -> "Template":
        self._from = {"dockerfile": content_or_path}
        return self

    # steps
    def run_cmd(self, command: Union[str, List[str]], user: Optional[str] = None) -> "Template":
        for c in _list(command):
            self._steps.append({"t": "RUN", "cmd": c, "user": user})
        return self

    def copy(self, src: Union[str, List[str]], dest: str, user: Optional[str] = None, mode: Optional[int] = None,
             force_upload: Optional[bool] = None) -> "Template":
        for s in _list(src):
            self._steps.append({"t": "COPY", "src": s, "dest": dest, "user": user, "mode": mode})
        return self

    def copy_items(self, items: List[Dict[str, Any]]) -> "Template":
        for i in items:
            self.copy(i["src"], i["dest"], i.get("user"), i.get("mode"))
        return self

    def remove(self, path: Union[str, List[str]], recursive: bool = False, force: bool = False,
               user: Optional[str] = None) -> "Template":
        flags = ("r" if recursive else "") + ("f" if force else "")
        return self.run_cmd(f"rm {'-' + flags + ' ' if flags else ''}{' '.join(shlex.quote(p) for p in _list(path))}", user)

    def rename(self, src: str, dest: str, force: bool = False, user: Optional[str] = None) -> "Template":
        return self.run_cmd(f"mv {'-f ' if force else ''}{shlex.quote(src)} {shlex.quote(dest)}", user)

    def make_dir(self, path: Union[str, List[str]], mode: Optional[int] = None, user: Optional[str] = None) -> "Template":
        """Deprecated: use ``mkdir(path)``."""
        return self.mkdir(path, mode, user)

    def mkdir(self, path: Union[str, List[str]], mode: Optional[int] = None, user: Optional[str] = None) -> "Template":
        m = f"-m {mode:o} " if mode is not None else ""
        return self.run_cmd(f"mkdir -p {m}{' '.join(shlex.quote(p) for p in _list(path))}", user)

    def make_symlink(self, src: str, dest: str, force: bool = False, user: Optional[str] = None) -> "Template":
        return self.run_cmd(f"ln -s{'f' if force else ''} {shlex.quote(src)} {shlex.quote(dest)}", user)

    def set_workdir(self, path: str) -> "Template":
        self._steps.append({"t": "WORKDIR", "path": path})
        return self

    def set_user(self, user: str) -> "Template":
        self._steps.append({"t": "USER", "user": user})
        return self

    def set_envs(self, envs: Dict[str, str]) -> "Template":
        self._steps.append({"t": "ENV", "envs": envs})
        return self

    def pip_install(self, packages: Optional[Union[str, List[str]]] = None, g: bool = True) -> "Template":
        pk = "-r requirements.txt" if packages is None else " ".join(shlex.quote(p) for p in _list(packages))
        return self.run_cmd(f"pip install --no-cache-dir {'' if g else '--user '}{pk}", "root" if g else None)

    def npm_install(self, packages: Optional[Union[str, List[str]]] = None, g: bool = False, dev: bool = False) -> "Template":
        pk = "" if packages is None else " " + " ".join(shlex.quote(p) for p in _list(packages))
        return self.run_cmd(f"npm install{' -g' if g else ''}{' --save-dev' if dev else ''}{pk}", "root" if g else None)

    def bun_install(self, packages: Optional[Union[str, List[str]]] = None, g: bool = False, dev: bool = False) -> "Template":
        pk = "" if packages is None else " " + " ".join(shlex.quote(p) for p in _list(packages))
        verb = "install" if packages is None else "add"
        return self.run_cmd(f"bun {verb}{' -g' if g else ''}{' -d' if dev else ''}{pk}", "root" if g else None)

    def apt_install(self, packages: Union[str, List[str]], no_install_recommends: bool = False) -> "Template":
        pk = " ".join(shlex.quote(p) for p in _list(packages))
        nir = "--no-install-recommends " if no_install_recommends else ""
        return self.run_cmd(f"apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y {nir}{pk} "
                            "&& rm -rf /var/lib/apt/lists/*", "root")

    def git_clone(self, url: str, path: Optional[str] = None, branch: Optional[str] = None, depth: Optional[int] = None,
                  user: Optional[str] = None) -> "Template":
        return self.run_cmd(f"git clone {'--branch ' + shlex.quote(branch) + ' ' if branch else ''}"
                            f"{'--depth ' + str(depth) + ' ' if depth else ''}{shlex.quote(url)}"
                            f"{' ' + shlex.quote(path) if path else ''}", user)

    def start_command(self, command: str, ready: Union[str, ReadyCmd]) -> "Template":
        """Starts ``command`` at the template's boot and waits for ``ready``: sandboxes start with it running."""
        self._start = command
        return self.ready_check(ready)

    def ready_check(self, ready: Union[str, ReadyCmd]) -> "Template":
        """How the template's service is known to be ready (a command, or wait_for_port, wait_for_url, ...)."""
        self._ready = ReadyCmd(cmd=ready) if isinstance(ready, str) else ready
        return self

    def set_start_cmd(self, start_cmd: str, ready_cmd: Union[str, ReadyCmd]) -> "Template":
        """Deprecated: use ``start_command(cmd, ready)``; this name goes in the next major release."""
        return self.start_command(start_cmd, ready_cmd)

    def set_ready_cmd(self, ready_cmd: Union[str, ReadyCmd]) -> "Template":
        """Deprecated: use ``ready_check(ready)``."""
        return self.ready_check(ready_cmd)

    def skip_cache(self) -> "Template":
        self._no_cache = True
        return self

    # output
    def _dockerfile(self, parent_tag: Optional[str] = None) -> str:
        lines: List[str] = []
        if "dockerfile" in self._from:
            d = self._from["dockerfile"]
            if "\n" not in d and not d.lstrip().upper().startswith("FROM "):
                with open(os.path.join(self._ctx, d), encoding="utf-8") as f:
                    d = f.read()
            lines.append(d.rstrip())
        elif "template" in self._from:
            if not parent_tag:
                raise TemplateException(f"template {self._from['template']} has no image to build on")
            lines.append(f"FROM {parent_tag}")
        else:
            lines.append(f"FROM {self._from.get('image', 'debian:bookworm')}")
        if self._no_cache:
            lines.append(f"ARG BLINKVM_CACHE_BUST={int(time.time())}")
        user = "root"
        for i, s in enumerate(self._steps):
            t = s["t"]
            if t == "RUN":
                run = f"RUN {json.dumps(['/bin/sh', '-c', s['cmd']]) if chr(10) in s['cmd'] else s['cmd']}"
                if s.get("user") and s["user"] != user:
                    lines += [f"USER {s['user']}", run, f"USER {user}"]
                else:
                    lines.append(run)
            elif t == "COPY":
                flags = (f"--chown={s['user']} " if s.get("user") else "") + (f"--chmod={s['mode']:o} " if s.get("mode") is not None else "")
                # A file goes to the destination path itself (inside it when it ends with /); a folder's contents go
                # into the destination folder.
                src = os.path.join(self._ctx, s["src"])
                rel = f"ctx/{i}/" if os.path.isdir(src) else f"ctx/{i}/{os.path.basename(src)}"
                lines.append(f"COPY {flags}{json.dumps(rel)} {json.dumps(s['dest'])}")
            elif t == "ENV":
                lines += [f"ENV {k}={json.dumps(v)}" for k, v in s["envs"].items()]
            elif t == "WORKDIR":
                lines.append(f"WORKDIR {json.dumps(s['path'])}")
            elif t == "USER":
                user = s["user"]
                lines.append(f"USER {user}")
        # A microVM template's image ends as root (its builder refuses another final user); the last set_user is the
        # user the start command runs as. Commands run as root unless they name a user.
        if user != "root" and not (self._start or self._ready):
            lines.append("USER root")
        df = "\n".join(lines) + "\n"
        if self._start or self._ready:
            df = with_start_hook(df, self._start, self._ready, user)
        return df

    def _context(self, dockerfile: str) -> Optional[bytes]:
        copies = [(i, s) for i, s in enumerate(self._steps) if s["t"] == "COPY"]
        if not copies:
            return None
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            data = dockerfile.encode()
            ti = tarfile.TarInfo("Dockerfile")
            ti.size = len(data)
            ti.mtime = int(time.time())
            tar.addfile(ti, io.BytesIO(data))
            for i, s in copies:
                src = os.path.abspath(os.path.join(self._ctx, s["src"]))
                if not src.startswith(self._ctx):
                    raise FileUploadException(f"copy source {s['src']} is outside {self._ctx}")
                if not os.path.exists(src):
                    raise FileUploadException(f"copy source {s['src']} does not exist in {self._ctx}")

                def keep(ti: tarfile.TarInfo) -> Optional[tarfile.TarInfo]:
                    ti.uid = ti.gid = 0
                    ti.uname = ti.gname = ""
                    return ti
                is_ignored = _create_ignore_matcher(self._ignore)
                if os.path.isdir(src):
                    src_rel = os.path.relpath(src, self._ctx)
                    if not is_ignored(src_rel, True):
                        for root, dirs, files in os.walk(src):
                            dirs[:] = [
                                d for d in dirs
                                if not is_ignored(os.path.relpath(os.path.join(root, d), self._ctx), True)
                            ]
                            for f in files:
                                full = os.path.join(root, f)
                                rel = os.path.relpath(full, self._ctx)
                                if is_ignored(rel, False):
                                    continue
                                tar.add(full, arcname=f"ctx/{i}/{os.path.relpath(full, src)}", filter=keep)
                else:
                    tar.add(src, arcname=f"ctx/{i}/{os.path.basename(src)}", filter=keep)
        return buf.getvalue()

    @staticmethod
    def to_dockerfile(template: "Template") -> str:
        return template._dockerfile("<parent template>")

    # statics (blocking); AsyncTemplate has the same ones as coroutines
    @staticmethod
    def build(template: "Template", alias: Optional[str] = None, **kw: Any) -> BuildInfo:
        from ._sync import _run
        return _run(AsyncTemplate.build(template, alias, **kw))

    @staticmethod
    def build_in_background(template: "Template", alias: Optional[str] = None, **kw: Any) -> BuildInfo:
        from ._sync import _run
        return _run(AsyncTemplate.build_in_background(template, alias, **kw))

    @staticmethod
    def get_build_status(build: BuildInfo, logs_offset: int = 0, **kw: Any) -> Dict[str, Any]:
        from ._sync import _run
        return _run(AsyncTemplate.get_build_status(build, logs_offset, **kw))

    @staticmethod
    def exists(name: str, **kw: Any) -> bool:
        from ._sync import _run
        return _run(AsyncTemplate.exists(name, **kw))

    @staticmethod
    def alias_exists(alias: str, **kw: Any) -> bool:
        return Template.exists(alias, **kw)

    @staticmethod
    def get_info(name: str, **kw: Any) -> Dict[str, Any]:
        from ._sync import _run
        return _run(AsyncTemplate.get_info(name, **kw))

    @staticmethod
    def list(**kw: Any) -> List[Dict[str, Any]]:  # type: ignore[override]
        from ._sync import _run
        return _run(AsyncTemplate.list(**kw))

    @staticmethod
    def delete(name: str, **kw: Any) -> bool:
        from ._sync import _run
        return _run(AsyncTemplate.delete(name, **kw))

    @staticmethod
    def list_builds(name: str, **kw: Any) -> Dict[str, Any]:
        from ._sync import _run
        return _run(AsyncTemplate.list_builds(name, **kw))

    @staticmethod
    def set_current_build(name: str, version: Union[int, str], **kw: Any) -> None:
        from ._sync import _run
        return _run(AsyncTemplate.set_current_build(name, version, **kw))

    @staticmethod
    def publish(name: str, public: bool = True, **kw: Any) -> Dict[str, Any]:
        from ._sync import _run
        return _run(AsyncTemplate.publish(name, public, **kw))


class AsyncTemplate(Template):
    """The template builder with coroutine statics (``await AsyncTemplate.build(t, "name")``)."""

    @staticmethod
    async def build(template: Template, alias: Optional[str] = None, *, name: Optional[str] = None,  # type: ignore[override]
                    on_build_logs: Optional[Callable[[LogEntry], Any]] = None, timeout: float = 1800, **kw: Any) -> BuildInfo:
        info = await AsyncTemplate.build_in_background(template, alias, name=name, **kw)
        seen = 0
        deadline = time.monotonic() + timeout
        while True:
            st = await AsyncTemplate.get_build_status(info, seen, **_conn_kw(kw))
            for e in st["log_entries"]:
                if on_build_logs:
                    on_build_logs(e)
            seen += len(st["log_entries"])
            if st["status"] == "ready":
                return info
            if st["status"] == "error":
                raise BuildException(st.get("reason") or f"template {info.name} failed to build", 500, "build_failed")
            if time.monotonic() > deadline:
                raise BuildException(f"template {info.name} is still building", 504, "timeout")
            await asyncio.sleep(2)

    @staticmethod
    async def build_in_background(template: Template, alias: Optional[str] = None, *, name: Optional[str] = None,  # type: ignore[override]
                                  tags: Optional[List[str]] = None, cpu_count: Optional[int] = None,
                                  memory_mb: Optional[int] = None, build_size: Optional[str] = None,
                                  arch: Optional[str] = None, **kw: Any) -> BuildInfo:
        n = name or alias
        if not n:
            raise SandboxError(400, "bad_request", "a template build needs a name")
        http = _Http(_resolve(**_conn_kw(kw)))
        parent = template._from.get("template")
        tag = None
        if parent:
            try:
                p = await http.json("GET", f"/v1/templates/{parent}", idempotent=True, subject="template")
            except SandboxError as e:
                raise map_error(e, "template")
            tag = p.get("tag") or p.get("image")
        df = template._dockerfile(tag)
        ctx = template._context(df)
        body: Dict[str, Any] = {"name": n}
        if ctx is not None:
            up = await http.json("POST", "/v1/templates/uploads", json_body={})
            async with httpx.AsyncClient(timeout=httpx.Timeout(300, connect=15)) as c:
                r = await c.put(up["url"], content=ctx)
            if r.status_code >= 400:
                raise FileUploadException(f"uploading the build context failed: {r.status_code}", r.status_code)
            body.update(contextUploadId=up["uploadId"], dockerfilePath="Dockerfile")
        else:
            body["dockerfile"] = df
        for k, v in (("tags", tags), ("fromTemplate", parent), ("cpuCount", cpu_count), ("memoryMB", memory_mb),
                     ("buildSize", build_size), ("arch", arch)):
            if v:
                body[k] = v
        t = await http.json("POST", "/v1/templates", json_body=body, subject="template")
        # This build's version is its tag's suffix: its status is read by version, so a concurrent build of the same
        # name never answers for it.
        t = t or {}
        tag = t.get("tag") or ""
        v = t.get("version") or (tag.rsplit(":", 1)[-1] if ":" in tag else None)
        return BuildInfo(alias=n, name=n, template_id=n, build_id=str(v) if v else "current", tags=tags or [],
                         build_sandbox_id=t.get("buildSandboxId"))

    @staticmethod
    async def get_build_status(build: BuildInfo, logs_offset: int = 0, **kw: Any) -> Dict[str, Any]:  # type: ignore[override]
        http = _Http(_resolve(**_conn_kw(kw)))
        versioned = build.build_id not in ("", "current")
        t = await http.json("GET", f"/v1/templates/{build.template_id}" + (f"/builds/{build.build_id}" if versioned else ""),
                            idempotent=True, subject="template")
        path = (f"/v1/templates/{build.template_id}/builds/{build.build_id}/logs" if versioned
                else f"/v1/templates/{build.template_id}/logs")
        try:
            logs = (await http.json("GET", path, idempotent=True)).get("logs", [])
        except SandboxError:
            logs = []
        lines = logs[logs_offset:]
        st = t.get("status")
        return {"template_id": build.template_id, "build_id": build.build_id,
                "status": "ready" if st == "ready" else "error" if st == "failed" else "building",
                "logs": lines, "reason": t.get("error"),
                "log_entries": [LogEntry(datetime.now(timezone.utc), "error" if "error" in ln.lower() else "info", ln)
                                for ln in lines]}

    @staticmethod
    async def exists(name: str, **kw: Any) -> bool:  # type: ignore[override]
        res = await _Http(_resolve(**_conn_kw(kw))).request("GET", f"/v1/templates/{name}", idempotent=True, raw=True)
        if res.status_code == 404:
            return False
        if res.status_code >= 400:
            raise map_error(SandboxError(res.status_code, "error", res.text), "template")
        return True

    @staticmethod
    async def get_info(name: str, **kw: Any) -> Dict[str, Any]:  # type: ignore[override]
        return await _Http(_resolve(**_conn_kw(kw))).json("GET", f"/v1/templates/{name}", idempotent=True, subject="template")

    @staticmethod
    async def list(**kw: Any) -> List[Dict[str, Any]]:  # type: ignore[override]
        r = await _Http(_resolve(**_conn_kw(kw))).json("GET", "/v1/templates", idempotent=True)
        return r if isinstance(r, list) else r.get("templates", [])

    @staticmethod
    async def delete(name: str, **kw: Any) -> bool:  # type: ignore[override]
        res = await _Http(_resolve(**_conn_kw(kw))).request("DELETE", f"/v1/templates/{name}", idempotent=True, raw=True)
        if res.status_code == 404:
            return False
        if res.status_code >= 400:
            raise map_error(SandboxError(res.status_code, "error", res.text), "template")
        return True

    @staticmethod
    async def list_builds(name: str, **kw: Any) -> Dict[str, Any]:  # type: ignore[override]
        return await _Http(_resolve(**_conn_kw(kw))).json("GET", f"/v1/templates/{name}/builds", idempotent=True, subject="template")

    @staticmethod
    async def set_current_build(name: str, version: Union[int, str], **kw: Any) -> None:  # type: ignore[override]
        await _Http(_resolve(**_conn_kw(kw))).json("POST", f"/v1/templates/{name}/builds/{version}/current", json_body={}, subject="template")

    @staticmethod
    async def publish(name: str, public: bool = True, **kw: Any) -> Dict[str, Any]:  # type: ignore[override]
        return await _Http(_resolve(**_conn_kw(kw))).json("PATCH", f"/v1/templates/{name}", json_body={"public": public},
                                                           idempotent=True, subject="template")


def _conn_kw(kw: Dict[str, Any]) -> Dict[str, Any]:
    return {k: kw[k] for k in ("api_key", "api_url", "domain", "request_timeout", "headers") if k in kw}


api_entries(AsyncTemplate)
