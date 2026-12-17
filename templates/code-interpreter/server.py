#!/usr/bin/env python3
"""BlinkVM code-execution server for the code-interpreter-v1 template.

It listens on port 49999 inside the sandbox and runs code in Jupyter kernels (upstream jupyter_client and ipykernel,
BSD-licensed), one kernel per context:

  GET    /health                  "OK"
  POST   /warm                    starts and warms the default Python kernel (refused with 409 during golden boot)
  GET    /contexts                every context: [{"id", "language", "cwd"}]
  POST   /contexts                {"language"?, "cwd"?} -> {"id", "language", "cwd"}
  POST   /contexts/{id}/restart   restarts the context's kernel, keeping its id
  DELETE /contexts/{id}           shuts the context's kernel down
  POST   /execute                 {"code", "context_id"?, "language"?, "env_vars"?, "timeout_ms"?}
                                  -> newline-delimited JSON, one event a line, ending with {"type": "end_of_execution"}

Events of a run: number_of_executions, stdout, stderr, result (a MIME bundle's fields, is_main_result for the cell's
own value), error, end_of_execution. A run past timeout_ms, a kernel that dies and a restart mid-run each end with an
error event (TimeoutError, KernelDied, Restarted) before end_of_execution; a client that hangs up interrupts its run.

Kernels start and warm their default Python kernel while the template's golden boots (/run/e2b-golden-boot), so both
ready clones and pool misses restore with Python, numpy, pandas, matplotlib, display and traceback paths already warm.
Because two clones restored from one golden share user-space memory while Firecracker's VMGenID reseeds kernel entropy,
every clone rotates its default context ID and reseeds Python's and NumPy's PRNGs from os.urandom(32) once — during
POST /warm on ready clones (~3 ms), or before the first /execute or /contexts (or via the /dev/shm/e2b/tokens claim
watcher) on a pool miss. A create's environment variables reach a run through the sandbox's env handoff (envs.py), for a
caller presenting a token the sandbox was handed.
"""

import importlib.util
import json
import os
import re
import select
import socket
import stat
import sys
import threading
import time
import urllib.request
import uuid
from contextlib import nullcontext
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Empty

from jupyter_client.kernelspec import KernelSpecManager, NoSuchKernel
from jupyter_client.manager import KernelManager

PORT = int(os.environ.get("BLINKVM_CI_PORT", "49999"))
HOME = os.environ.get("BLINKVM_CI_HOME", "/home/user")
ENVS_HELPER = os.environ.get("BLINKVM_CI_ENVS", "/usr/local/bin/e2b-envs.py")
MAX_BODY = 16 << 20
RUNTIME = os.environ.get("BLINKVM_CI_RUNTIME", "/run/blinkvm-code-interpreter")
GOLDEN_BOOT_FILE = os.environ.get("BLINKVM_CI_GOLDEN_BOOT", "/run/e2b-golden-boot")
TOKENS_FILE = os.environ.get("BLINKVM_CI_TOKENS", "/dev/shm/e2b/tokens")
WARM_TIMEOUT = float(os.environ.get("BLINKVM_CI_WARM_TIMEOUT", "15"))
GOLDEN_WARM_TIMEOUT = float(os.environ.get("BLINKVM_CI_GOLDEN_WARM_TIMEOUT", "30"))
GOLDEN_WARM = os.environ.get("BLINKVM_CI_GOLDEN_WARM", "1") != "0"
CLAIM_POLL_INTERVAL = float(os.environ.get("BLINKVM_CI_CLAIM_POLL", "0.01"))
# Modules pre-imported inside a function during POST /warm so they live in sys.modules without adding names to globals().
WARM_MODULES = ("numpy", "pandas", "matplotlib", "matplotlib.pyplot")
def warm_import_code(modules):
    """Kernel code that imports modules inside a function (any failure ignored), adding no names to globals()."""
    return (
        "def __blinkvm_warm():\n"
        "    import importlib\n"
        f"    for __m in {tuple(modules)!r}:\n"
        "        try:\n"
        "            importlib.import_module(__m)\n"
        "        except Exception:\n"
        "            pass\n"
        "__blinkvm_warm()\n"
        "del __blinkvm_warm\n"
    )


WARM_CODE = warm_import_code(WARM_MODULES)
# Reseeds user-space PRNGs and rotates kernel Jupyter identity in a golden-started Python kernel from fresh kernel
# entropy (VMGenID) without touching globals(). Propagates any error so the caller restarts the kernel cleanly.
RESEED_CODE = (
    "def __blinkvm_reseed():\n"
    "    import os, random, sys, uuid\n"
    "    random.seed(os.urandom(32))\n"
    "    if 'numpy.random' in sys.modules or 'numpy' in sys.modules:\n"
    "        import numpy.random as _nr\n"
    "        _b = os.urandom(32)\n"
    "        _nr.seed([int.from_bytes(_b[i:i + 4], 'little') for i in range(0, 32, 4)])\n"
    "    if 'IPython' in sys.modules:\n"
    "        from IPython import get_ipython as _get_ip\n"
    "        _ip = _get_ip()\n"
    "        _k = getattr(_ip, 'kernel', None)\n"
    "        if _k is not None:\n"
    "            if hasattr(_k, 'ident'):\n"
    "                _k.ident = str(uuid.uuid4())\n"
    "            _s = getattr(_k, 'session', None)\n"
    "            if _s is not None and hasattr(_s, 'session'):\n"
    "                _s.session = str(uuid.uuid4())\n"
    "__blinkvm_reseed()\n"
    "del __blinkvm_reseed\n"
)
# A pool miss's warm-up imports one module a step, so a run that arrives meanwhile waits at most for one import.
WARM_IMPORT_STEPS = tuple(warm_import_code((m,)) for m in WARM_MODULES)
# Environment variables read at Python, native-library or pre-imported-library startup: if a create sets one of these,
# the first execute restarts a kernel that was started before those values were known (such as by /warm) once.
KERNEL_START_ENV_VARS = frozenset((
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LANG",
    "LANGUAGE",
    "MATPLOTLIBRC",
    "IPYTHONDIR",
    "TMPDIR",  # tempfile caches its directory at kernel start
    "TEMP",
    "TMP",
))
# PYTHONPATH, LC_ALL, MPLBACKEND, glibc's malloc and tunables, OpenMP/MKL/OpenBLAS/GotoBLAS settings, numpy's NPY_*.
KERNEL_START_ENV_PREFIXES = (
    "PYTHON", "LC_", "MPL", "XDG_", "JUPYTER_", "MALLOC_", "GLIBC_", "OMP_", "KMP_", "MKL_", "OPENBLAS_", "GOTO_", "NPY_",
)
KERNEL_START_ENV_SUFFIXES = ("_NUM_THREADS",)  # NUMEXPR_, VECLIB_MAXIMUM_, BLIS_, ... thread counts
# Variables every kernel gets from kernel_env whatever a create sets: a restart for them would change nothing.
KERNEL_FORCED_ENV = frozenset(("HOME", "PYTHONUNBUFFERED"))


def starts_kernel(name):
    """Whether a create's variable is read at kernel start (so a kernel started without it must restart once)."""
    if name in KERNEL_FORCED_ENV:
        return False
    return name in KERNEL_START_ENV_VARS or name.startswith(KERNEL_START_ENV_PREFIXES) or name.endswith(KERNEL_START_ENV_SUFFIXES)
# Internal server variables never inherited by kernels.
SERVER_VARS = (
    "BLINKVM_CI_PORT",
    "BLINKVM_CI_HOME",
    "BLINKVM_CI_ENVS",
    "BLINKVM_CI_RUNTIME",
    "BLINKVM_CI_GOLDEN_BOOT",
    "BLINKVM_CI_TOKENS",
    "BLINKVM_CI_WARM_TIMEOUT",
    "BLINKVM_CI_GOLDEN_WARM_TIMEOUT",
    "BLINKVM_CI_GOLDEN_WARM",
    "BLINKVM_CI_CLAIM_POLL",
)
# The names of a create's variables, which the start hook keeps (their values only in memory, envs.py): a server started
# by a create's hook has them in its own environment, and no kernel inherits them from it.
CREATE_ENV_NAMES_FILE = "/etc/e2b/create-env-names"
HOOK_VARS = ("E2B_CREATE_ENV_NAMES", "E2B_ENVD_TOKEN_SHA256")
# A JavaScript or TypeScript (Deno) context gets Node's globals as a Node kernel has them: CommonJS require (resolved
# from the context's directory), Buffer, global, setImmediate and clearImmediate (process is Deno's own global).
DENO_PRELUDE = (
    'import {{ createRequire as __blinkvmRequire }} from "node:module";\n'
    'import {{ Buffer as __blinkvmBuffer }} from "node:buffer";\n'
    'import {{ setImmediate as __blinkvmSetImmediate, clearImmediate as __blinkvmClearImmediate }} from "node:timers";\n'
    "globalThis.require = __blinkvmRequire({url});\n"
    "globalThis.Buffer = __blinkvmBuffer;\n"
    "globalThis.global = globalThis;\n"
    "globalThis.setImmediate = __blinkvmSetImmediate;\n"
    "globalThis.clearImmediate = __blinkvmClearImmediate;\n"
)


# Language names a caller may use, to the kernelspec that runs them.
LANGUAGES = {
    "python": "python3",
    "python3": "python3",
    "javascript": "deno",
    "js": "deno",
    "typescript": "deno",
    "ts": "deno",
    "bash": "bash",
    "sh": "bash",
    "r": "ir",
    "java": "java",
}
# The language a context reports for each spelling.
CANONICAL = {"python3": "python", "js": "javascript", "ts": "typescript", "sh": "bash"}
DEFAULT_LANGUAGES = ("python", "javascript")

# A MIME type of a display or result, to its field in a result event; any other goes under "extra".
MIME_FIELDS = {
    "text/plain": "text",
    "text/html": "html",
    "text/markdown": "markdown",
    "image/svg+xml": "svg",
    "image/png": "png",
    "image/jpeg": "jpeg",
    "application/pdf": "pdf",
    "text/latex": "latex",
    "application/json": "json",
    "application/javascript": "javascript",
}

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

# Deno kernels start one at a time: two starting at once can crash one (Deno's Jupyter kernel panicked in its zeromq
# socket during startup), which the caller saw as "Kernel died before replying to kernel_info".
DENO_START_LOCK = threading.Lock()
# A Deno kernel that dies during startup gets two more tries; one that times out does not, so a start never waits twice.
START_RETRYABLE = "died before replying to kernel_info"
DENO_START_ATTEMPTS = 3
# Some Deno releases (2.8, 2.9) send a run's result just after its idle status. After a Deno run's idle, the server sends
# the kernel a kernel_info request and reads on until that request's own idle: the kernel answers requests in order, so
# whatever the run sent comes first. BARRIER_SECONDS bounds the wait for a kernel that never answers.
BARRIER_SECONDS = 2


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def load_envs_helper():
    """The sandbox's env handoff (envs.py, installed where the guest looks for it); None where it is absent."""
    try:
        spec = importlib.util.spec_from_file_location("blinkvm_envs", ENVS_HELPER)
        if spec is None or spec.loader is None:
            return None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except (OSError, SyntaxError, ImportError):
        return None


ENVS = load_envs_helper()


def create_envs(token_hash):
    """A create's variables for a caller presenting the SHA-256 of a token the sandbox was handed; {} otherwise."""
    if ENVS is None or not token_hash:
        return {}
    try:
        return ENVS.create_envs(token_hash)
    except Exception:  # noqa: BLE001 - a broken handoff never fails a run
        return {}


class KernelStartError(RuntimeError):
    """A context's kernel did not start."""


class ContextRemoved(LookupError):
    """The context was removed."""


def stop_client(kc):
    """Best-effort close of a retired BlockingKernelClient on the thread that owns it."""
    if kc is None:
        return
    try:
        kc.stop_channels()
    except Exception:  # noqa: BLE001 - best-effort close of a retired client
        pass


def cleanup_km(km):
    """Best-effort cleanup of a dead KernelManager's IPC sockets and connection file."""
    if km is None:
        return
    try:
        km.cleanup_resources(restart=False)
    except Exception:  # noqa: BLE001
        try:
            km.cleanup_connection_file()
        except Exception:  # noqa: BLE001
            pass


def drain_stale(kc, max_msgs=1000):
    """Drains already-queued iopub and shell messages left over from before this run without blocking."""
    for getter in (kc.get_iopub_msg, kc.get_shell_msg):
        for _ in range(max_msgs):
            try:
                getter(timeout=0)
            except Empty:
                break


class Context:
    def __init__(self, language, cwd):
        self.id = str(uuid.uuid4())
        self.language = language
        self.cwd = cwd
        self.kernel_name = LANGUAGES[language]
        self.km = None
        self.generation = 0
        self._kc = None  # parked BlockingKernelClient, borrowed exclusively by one run at a time
        self._kc_generation = None
        self.run_lock = threading.Lock()  # one run at a time
        self.state_lock = threading.Lock()  # start, restart, shutdown, client parking
        self.create_env = {}  # a create's variables, for a context made by a caller presenting a handed token
        self._km_create_env = {}  # the create_env snapshot the current kernel process was launched with
        self._km_env = {}  # the whole environment the current kernel process was launched with
        self.prewarmed = False  # True when started by POST /warm or golden boot before any claim
        self.from_golden = False  # True when started during golden boot and not yet reseeded in this clone
        self._warmed = False  # True once WARM_CODE completed on this context
        self.used = False  # True once the first user execute has begun on this context
        self.removed = False

    def view(self):
        return {"id": self.id, "language": self.language, "cwd": self.cwd}

    def kernel_env(self):
        env = dict(os.environ)
        for k in (*SERVER_VARS, *HOOK_VARS):
            env.pop(k, None)
        for k in inherited_create_names():
            env.pop(k, None)
        env["MPLBACKEND"] = "module://matplotlib_inline.backend_inline"
        env.update(self.create_env)
        env.update({"HOME": HOME, "PYTHONUNBUFFERED": "1"})
        return env

    def start(self, create_env=None, startup_timeout=60):
        with self.state_lock:
            if self.removed:
                raise ContextRemoved(self.id)
            if create_env and not self.create_env:
                self.create_env = dict(create_env)
            if self.km is not None and self.km.is_alive():
                return
        with DENO_START_LOCK if self.kernel_name == "deno" else nullcontext():
            self.start_kernel(startup_timeout=startup_timeout)

    def prepare_for_execute(self, create_env=None, contexts=None):
        """Ensures the kernel is running; restarts an unused Python kernel once if create_env sets a start-time var."""
        restart_km = None
        stale_kc = None
        rotate_golden = False
        with self.state_lock:
            if self.removed:
                raise ContextRemoved(self.id)
            if create_env and not self.create_env:
                self.create_env = dict(create_env)
            needs_restart = (
                self.language == "python"
                and not self.used
                and self.km is not None
                and self.km.is_alive()
                and bool(create_env)
                and any(
                    starts_kernel(k) and self._km_env.get(k) != str(v)
                    for k, v in create_env.items()
                )
            )
            self.used = True
            self.prewarmed = False
            if needs_restart:
                rotate_golden = self.from_golden
                self._warmed = False
                self.create_env = dict(create_env)
                self.generation += 1
                restart_km, self.km = self.km, None
                stale_kc, self._kc, self._kc_generation = self._kc, None, None
        # Rotate ctx.id BEFORE clearing from_golden so a concurrent GET /contexts never observes the golden ID.
        if rotate_golden:
            if contexts is not None:
                contexts.rotate_id(self)
            with self.state_lock:
                self.from_golden = False
        stop_client(stale_kc)
        if restart_km is not None:
            try:
                restart_km.shutdown_kernel(now=True)
            except Exception:  # noqa: BLE001
                pass
        self.start(create_env)

    def start_kernel(self, startup_timeout=60):
        dead_km = None
        stale_kc = None
        with self.state_lock:
            if self.removed:
                raise ContextRemoved(self.id)
            if self.km is not None and self.km.is_alive():
                return
            if self.km is not None:
                dead_km, self.km = self.km, None
                self.generation += 1
                stale_kc, self._kc, self._kc_generation = self._kc, None, None
        stop_client(stale_kc)
        cleanup_km(dead_km)
        stale_kc = None
        with self.state_lock:
            if self.removed:
                raise ContextRemoved(self.id)
            if self.km is not None and self.km.is_alive():
                return
            # Python uses Unix domain sockets inside the root-only 0700 RUNTIME dir when sun_path fits (faster than
            # loopback TCP and OS-enforced against non-root processes); other kernels (Deno, Java) use signed loopback TCP.
            use_ipc = self.kernel_name == "python3" and len(RUNTIME) + 32 <= 96
            conn_name = f"k-{self.id[:12]}.json" if use_ipc else f"kernel-{self.id}.json"
            km_kwargs = {
                "kernel_name": self.kernel_name,
                "connection_file": os.path.join(RUNTIME, conn_name),
            }
            if use_ipc:
                km_kwargs["transport"] = "ipc"
            try:
                km = KernelManager(**km_kwargs)
            except TypeError:
                km_kwargs.pop("transport", None)
                km = KernelManager(**km_kwargs)
            env = self.kernel_env()
            start_kwargs = {"cwd": self.cwd, "env": env}
            if self.kernel_name == "python3":
                start_kwargs["extra_arguments"] = ["--HistoryManager.hist_file=:memory:"]
            try:
                km.start_kernel(**start_kwargs)
            except TypeError:
                start_kwargs.pop("extra_arguments", None)
                km.start_kernel(**start_kwargs)
            self._km_create_env = dict(self.create_env)
            self._km_env = env
            if self.km is not None:
                self.generation += 1
            self.km = km
            gen = self.generation
            stale_kc, self._kc, self._kc_generation = self._kc, None, None
        stop_client(stale_kc)
        kc = None
        healthy = False
        try:
            kc = self._new_client(km, timeout=startup_timeout)
            self.prelude(kc)
            healthy = True
        except Exception:
            self.release_client(kc, gen, healthy=False)
            stale_kc = None
            shut_km = None
            with self.state_lock:
                if self.km is km and self.generation == gen:
                    self.generation += 1
                    self.km = None
                    stale_kc, self._kc, self._kc_generation = self._kc, None, None
                    shut_km = km
            stop_client(stale_kc)
            if shut_km is not None:
                try:
                    shut_km.shutdown_kernel(now=True)
                except Exception:  # noqa: BLE001
                    pass
            raise
        self.release_client(kc, gen, healthy=healthy)

    def prelude(self, kc):
        if self.kernel_name == "deno":
            url = "file://" + urllib.request.pathname2url(self.cwd.rstrip("/") + "/")
            run_silent(kc, DENO_PRELUDE.format(url=json.dumps(url)))

    def _new_client(self, km, timeout=60):
        kc = km.blocking_client()
        try:
            kc.start_channels()
            kc.wait_for_ready(timeout=timeout)
        except Exception:
            stop_client(kc)
            raise
        return kc

    def client(self):
        """Creates a fresh ready client for the current kernel."""
        with self.state_lock:
            km = self.km
        if km is None:
            raise RuntimeError("kernel is not running")
        return self._new_client(km)

    def acquire_client(self):
        """Borrows the context's parked client (creating one if none is parked), returning (generation, kc).

        Popping _kc under state_lock guarantees only one thread ever touches a given zmq client, even if restart() or
        shutdown() runs concurrently while a cell is executing. Uses channels_running (not kc.is_alive(), which relies
        on HBChannel's 1 s heartbeat and can trip during >1 s blocking cells or VM snapshot/restore); kernel process
        liveness is checked via self.km.is_alive().
        """
        stale_kc = None
        with self.state_lock:
            if self.removed:
                raise ContextRemoved(self.id)
            km = self.km
            gen = self.generation
            if km is None:
                raise RuntimeError("kernel is not running")
            if self._kc is not None and self._kc_generation == gen:
                kc = self._kc
                self._kc = None
                self._kc_generation = None
                if getattr(kc, "channels_running", True):
                    return gen, kc
                stale_kc = kc
        stop_client(stale_kc)
        return gen, self._new_client(km)

    def release_client(self, kc, generation, healthy=True):
        """Parks a borrowed client back on the context if still healthy for the current generation; else closes it."""
        if kc is None:
            return
        to_close = None
        with self.state_lock:
            can_park = (
                healthy
                and not self.removed
                and self.km is not None
                and self.generation == generation
                and self.km.is_alive()
                and getattr(kc, "channels_running", True)
            )
            if can_park:
                to_close = None if self._kc is kc else self._kc
                self._kc = kc
                self._kc_generation = generation
            else:
                to_close = kc
        stop_client(to_close)

    def restart(self):
        # The run in flight learns of the restart at once, before this waits for another Deno kernel's start.
        with self.state_lock:
            self.generation += 1
            self.from_golden = False
            self._warmed = False
            stale_kc, self._kc, self._kc_generation = self._kc, None, None
            km = self.km
        stop_client(stale_kc)
        if km is None:
            return
        with DENO_START_LOCK if self.kernel_name == "deno" else nullcontext():
            stale_kc = None
            replace_km = None
            try:
                with self.state_lock:
                    if self.removed or self.km is None:
                        return
                    self.generation += 1  # a run that started while this waited also ends with Restarted
                    gen = self.generation
                    km = self.km
                    stale_kc, self._kc, self._kc_generation = self._kc, None, None
                    if self.create_env != self._km_create_env:
                        replace_km, self.km = km, None
                    else:
                        km.restart_kernel(now=True)
            finally:
                stop_client(stale_kc)
            if replace_km is not None:
                try:
                    replace_km.shutdown_kernel(now=True)
                except Exception:  # noqa: BLE001
                    pass
                self.start_kernel()
                return
            kc = self._new_client(km)
        healthy = False
        try:
            self.prelude(kc)
            healthy = True
        finally:
            self.release_client(kc, gen, healthy=healthy)

    def shutdown(self):
        with self.state_lock:
            self.removed = True
            self.generation += 1
            km, self.km = self.km, None
            stale_kc, self._kc, self._kc_generation = self._kc, None, None
        stop_client(stale_kc)
        if km is not None:
            try:
                km.shutdown_kernel(now=True)
            except Exception:  # noqa: BLE001
                pass


def inherited_create_names():
    try:
        with open(CREATE_ENV_NAMES_FILE, encoding="utf-8") as f:
            return [n for n in f.readline().split() if n]
    except OSError:
        return []


class Contexts:
    def __init__(self):
        self.lock = threading.Lock()
        self.warm_lock = threading.Lock()
        self._default_locks = {}
        self.by_id = {}
        self.defaults = {}  # language -> context id

    def _default_lock(self, language):
        with self.lock:
            lk = self._default_locks.get(language)
            if lk is None:
                lk = threading.Lock()
                self._default_locks[language] = lk
            return lk

    def has_default(self, language):
        language = CANONICAL.get((language or "python").strip().lower(), (language or "python").strip().lower())
        with self.lock:
            cid = self.defaults.get(language)
            return bool(cid and cid in self.by_id)

    @staticmethod
    def available(language):
        name = LANGUAGES.get(language)
        if name is None:
            return False
        try:
            KernelSpecManager().get_kernel_spec(name)
            return True
        except NoSuchKernel:
            return False

    def create(self, language, cwd, create_env=None, prewarmed=False, startup_timeout=60):
        language = (language or "python").strip().lower()
        if language not in LANGUAGES or not self.available(language):
            raise LookupError(language)
        for attempt in range(1, DENO_START_ATTEMPTS + 1):
            ctx = Context(CANONICAL.get(language, language), cwd or HOME)
            ctx.prewarmed = prewarmed
            try:
                if startup_timeout == 60:
                    ctx.start(create_env)
                else:
                    ctx.start(create_env, startup_timeout=startup_timeout)
                break
            except Exception as err:  # noqa: BLE001 - a kernel that cannot start is the caller's answer, never a crash
                if attempt < DENO_START_ATTEMPTS and ctx.kernel_name == "deno" and START_RETRYABLE in str(err):
                    continue
                raise KernelStartError(f"the {ctx.language} kernel did not start: {err}") from err
        with self.lock:
            self.by_id[ctx.id] = ctx
        return ctx

    def default(self, language, create_env=None, prewarmed=False, startup_timeout=60):
        language = CANONICAL.get((language or "python").strip().lower(), (language or "python").strip().lower())
        with self.lock:
            cid = self.defaults.get(language)
            ctx = self.by_id.get(cid) if cid else None
        if ctx is not None:
            return ctx
        with self._default_lock(language):
            with self.lock:
                cid = self.defaults.get(language)
                ctx = self.by_id.get(cid) if cid else None
            if ctx is not None:
                return ctx
            ctx = self.create(language, HOME, create_env, prewarmed=prewarmed, startup_timeout=startup_timeout)
            with self.lock:
                self.defaults[language] = ctx.id
            return ctx

    def rotate_id(self, ctx):
        """Replaces ctx.id with a fresh UUID4 under self.lock so no two clones share a golden context ID."""
        with self.lock:
            old_id = ctx.id
            if self.by_id.get(old_id) is not ctx:
                return old_id
            new_id = str(uuid.uuid4())
            del self.by_id[old_id]
            ctx.id = new_id
            self.by_id[new_id] = ctx
            for lang, cid in list(self.defaults.items()):
                if cid == old_id:
                    self.defaults[lang] = new_id
            return new_id

    def ensure_reseeded(self, language="python"):
        """If the default context for language was started during golden boot, rotates its ID and reseeds its PRNGs."""
        with self.lock:
            cid = self.defaults.get(language)
            ctx = self.by_id.get(cid) if cid else None
        if ctx is None or not ctx.from_golden:
            return
        with ctx.run_lock:
            if ctx.from_golden and not ctx.removed:
                reseed_golden_context(ctx, self)

    def warm(self, timeout=None):
        """Starts/reseeds and warms the default Python context within timeout seconds."""
        budget = WARM_TIMEOUT if timeout is None else float(timeout)
        deadline = time.monotonic() + budget
        with self.warm_lock:
            with self.lock:
                cid = self.defaults.get("python")
                existing = self.by_id.get(cid) if cid else None
            if existing is not None and not existing.from_golden and (
                existing._warmed or existing.used or not existing.prewarmed
            ):
                return {"status": "ok", "already_warm": True, "id": existing.id}
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("warm budget exhausted before kernel start")
            ctx = existing if existing is not None else self.default(
                "python", prewarmed=True, startup_timeout=remaining
            )
            with ctx.run_lock:
                if ctx.removed or ctx.used or not ctx.prewarmed:
                    return {"status": "ok", "already_warm": True, "id": ctx.id}
                was_golden = ctx.from_golden
                if was_golden:
                    if deadline - time.monotonic() <= 0:
                        raise TimeoutError("warm budget exhausted before reseed")
                    reseeded = reseed_golden_context(ctx, self, timeout=max(0.5, deadline - time.monotonic()))
                    if not reseeded and ctx.removed:
                        raise KernelStartError("failed to reseed or restart golden python context")
                if not ctx._warmed:
                    if deadline - time.monotonic() <= 0:
                        raise TimeoutError("warm budget exhausted after kernel start")
                    if not warm_context(ctx, deadline, self):
                        raise TimeoutError("warm-up timed out")
                elif not was_golden:
                    return {"status": "ok", "already_warm": True, "id": ctx.id}
                # Touch the execute response serialization path so c1 hits warm Python bytecode.
                json.dumps(result_event({"text/plain": "42"}, True))
            return {"status": "ok", "already_warm": False, "id": ctx.id}

    def ensure_defaults(self, create_env=None):
        for language in DEFAULT_LANGUAGES:
            if self.available(language):
                try:
                    self.default(language, create_env)
                except Exception:  # noqa: BLE001 - a kernel that cannot start is left out of the list
                    pass

    def get(self, cid):
        with self.lock:
            return self.by_id.get(cid)

    def remove(self, cid):
        with self.lock:
            ctx = self.by_id.pop(cid, None)
            for lang, d in list(self.defaults.items()):
                if d == cid:
                    del self.defaults[lang]
        if ctx is not None:
            ctx.shutdown()
        return ctx is not None

    def all(self):
        """The default contexts first, in DEFAULT_LANGUAGES order, then the others in the order they were made."""
        with self.lock:
            first = [self.by_id[self.defaults[lang]] for lang in DEFAULT_LANGUAGES if self.defaults.get(lang) in self.by_id]
            rest = [c for c in self.by_id.values() if c not in first]
            return first + rest


CONTEXTS = Contexts()


def result_event(data, main, plain=False):
    """A result event of a MIME bundle; plain strips terminal colours from its text (Deno colours text/plain)."""
    ev = {"type": "result"}
    extra = {}
    for mime, value in (data or {}).items():
        field = MIME_FIELDS.get(mime)
        if field == "text" and plain and isinstance(value, str):
            ev[field] = ANSI.sub("", value)
        elif field:
            ev[field] = value
        else:
            extra[mime] = value
    ev["extra"] = extra
    ev["is_main_result"] = main
    return ev


ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def r_string(v):
    """An R string literal of v."""
    out = []
    for ch in str(v):
        if ch in ('"', "\\"):
            out.append("\\" + ch)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append("\\x%02x" % ord(ch))
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def env_code(language, values):
    """Kernel code that sets values (name -> value; None unsets), in each kernel's own way; None for Java, whose
    process environment cannot change after it starts (a context gets a create's variables when it is made)."""
    values = {k: v for k, v in (values or {}).items() if isinstance(k, str) and ENV_NAME.fullmatch(k)}
    if not values:
        return None
    if language == "python":
        lines = ["import os as __blinkvm_os"]
        for k, v in values.items():
            if v is None:
                lines.append(f"__blinkvm_os.environ.pop({k!r}, None)")
            else:
                lines.append(f"__blinkvm_os.environ[{k!r}] = {str(v)!r}")
        if "TZ" in values:
            lines.append("import time as __blinkvm_time")
            lines.append("if hasattr(__blinkvm_time, 'tzset'): __blinkvm_time.tzset()")
            lines.append("del __blinkvm_time")
        lines.append("del __blinkvm_os")
        return "\n".join(lines) + "\n"
    if language == "bash":
        return "\n".join(
            f"unset {k}" if v is None else f"export {k}='" + str(v).replace("'", "'\\''") + "'"
            for k, v in values.items()
        )
    if language in ("javascript", "typescript"):
        return "\n".join(
            f"Deno.env.delete({json.dumps(k)});" if v is None else f"Deno.env.set({json.dumps(k)}, {json.dumps(str(v))});"
            for k, v in values.items()
        )
    if language == "r":
        return "\n".join(
            f"invisible(Sys.unsetenv({r_string(k)}))" if v is None else f"invisible(Sys.setenv(`{k}` = {r_string(v)}))"
            for k, v in values.items()
        )
    return None


def env_snapshot_code(language, names):
    """Kernel code whose output is the current values of names as JSON (null for unset), to restore them after a run."""
    names = [n for n in names if isinstance(n, str) and ENV_NAME.fullmatch(n)]
    if not names:
        return None
    if language == "python":
        return f"import os as __o, json as __j; print(__j.dumps({{k: __o.environ.get(k) for k in {names!r}}})); del __o, __j"
    if language == "bash":
        return "python3 -c 'import json, os, sys; print(json.dumps({k: os.environ.get(k) for k in sys.argv[1:]}))' " + " ".join(names)
    if language in ("javascript", "typescript"):
        return f"console.log(JSON.stringify(Object.fromEntries({json.dumps(names)}.map((k) => [k, Deno.env.get(k) ?? null]))));"
    if language == "r":
        # Each value as the hex of its UTF-8 bytes, which any value survives (decoded in snapshot_values).
        vec = "c(" + ", ".join(r_string(n) for n in names) + ")"
        return (
            f"local({{ n <- {vec}; v <- Sys.getenv(n, unset = NA); "
            "h <- vapply(v, function(x) if (is.na(x)) 'null' else paste0('\"hex:', paste(as.character(charToRaw(enc2utf8(x))), collapse = ''), '\"'), ''); "
            "cat('{', paste0('\"', n, '\":', h, collapse = ','), '}', sep = '', '\\n') })"
        )
    return None


def snapshot_values(raw):
    """Parses a snapshot's JSON (its last line), decoding R's hex-encoded values."""
    values = json.loads(raw.strip().splitlines()[-1])
    if not isinstance(values, dict):
        return None
    out = {}
    for k, v in values.items():
        if isinstance(v, str) and v.startswith("hex:"):
            v = bytes.fromhex(v[4:]).decode("utf-8", "replace")
        out[k] = v
    return out


def run_silent(kc, code, timeout=30, wait_after_idle=False):
    """Runs code with no output of its own; returns what it printed to stdout.

    wait_after_idle drains iopub for 200 ms after idle for kernels (R's ir) that send stdout after their idle status;
    Python, Deno and Bash emit stdout before idle and return immediately.
    """
    msg_id = kc.execute(code, silent=False, store_history=False, allow_stdin=False)
    out = []
    deadline = time.monotonic() + timeout
    idle = False
    while time.monotonic() < deadline:
        try:
            msg = kc.get_iopub_msg(timeout=0.2 if idle else 0.5)
        except Empty:
            if idle:
                break
            continue
        if msg.get("parent_header", {}).get("msg_id") != msg_id:
            continue
        kind, content = msg["msg_type"], msg["content"]
        if kind == "stream" and content.get("name") == "stdout":
            out.append(content.get("text", ""))
        elif kind == "status" and content.get("execution_state") == "idle":
            if not wait_after_idle:
                break
            idle = True
    return "".join(out)


def run_warm(kc, code, timeout=5, alive=None):
    """Runs warm-up code silently without advancing execution_count or history; True once idle, False past timeout, None
    once alive() says the kernel it was sent to is gone (restarted or died), which no idle will ever end."""
    msg_id = kc.execute(code, silent=True, store_history=False, allow_stdin=False)
    deadline = time.monotonic() + max(0.1, timeout)
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            msg = kc.get_iopub_msg(timeout=min(0.25, remaining))
        except Empty:
            if alive is not None and not alive():
                return None
            continue
        if msg.get("parent_header", {}).get("msg_id") != msg_id:
            continue
        if msg["msg_type"] == "status" and msg["content"].get("execution_state") == "idle":
            return True


def run_reseed(kc, code, timeout=5, alive=None):
    """Runs RESEED_CODE silently and requires BOTH IOPub idle (with no error) AND a matching shell execute_reply ok."""
    msg_id = kc.execute(code, silent=True, store_history=False, allow_stdin=False)
    deadline = time.monotonic() + max(0.1, timeout)
    saw_error = False
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            msg = kc.get_iopub_msg(timeout=min(0.25, remaining))
        except Empty:
            if alive is not None and not alive():
                return None
            continue
        if msg.get("parent_header", {}).get("msg_id") != msg_id:
            continue
        if msg["msg_type"] == "error":
            saw_error = True
        elif msg["msg_type"] == "status" and msg["content"].get("execution_state") == "idle":
            if saw_error:
                return False
            break
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            reply = kc.get_shell_msg(timeout=min(0.25, remaining))
        except Empty:
            if alive is not None and not alive():
                return None
            continue
        if reply.get("parent_header", {}).get("msg_id") != msg_id:
            continue
        return reply.get("msg_type") == "execute_reply" and reply.get("content", {}).get("status") == "ok"


# The display path, once per warmed kernel: an HTML display's formatting and one figure rendered to PNG through
# IPython's print_figure (Agg's import, the font and the first render), on a figure pyplot never sees, so no backend is
# chosen and no figure reaches the sandbox's cells. Best-effort: a failure leaves that path cold.
DISPLAY_WARM_CODE = (
    "def __blinkvm_warm_display():\n"
    "    import sys\n"
    "    try:\n"
    "        from IPython import get_ipython\n"
    "        from IPython.display import HTML\n"
    "        get_ipython().display_formatter.format(HTML('<b>x</b>'))\n"
    "        if 'matplotlib' in sys.modules:\n"
    "            from matplotlib.figure import Figure\n"
    "            from matplotlib.backends.backend_agg import FigureCanvasAgg\n"
    "            from IPython.core.pylabtools import print_figure\n"
    "            _fig = Figure(figsize=(1, 1))\n"
    "            FigureCanvasAgg(_fig)\n"
    "            _fig.add_subplot().plot([1, 2, 3])\n"
    "            print_figure(_fig, 'png', bbox_inches='tight')\n"
    "    except Exception:\n"
    "        pass\n"
    "__blinkvm_warm_display()\n"
    "del __blinkvm_warm_display\n"
)
# A cell that raises, once per warmed kernel, through the kernel's own error path: IPython's first traceback parses its
# own sources and loads the highlighter (~0.45 s of CPU in a 2 vCPU sandbox), which otherwise lands on the first raising cell.
WARM_ERROR_CODE = "1/0"
# Then the warm-up's error is forgotten (sys.last_* and the traceback handler's frames), so %tb and %debug never show it.
FORGET_WARM_ERROR_CODE = (
    "def __blinkvm_forget_error():\n"
    "    import sys\n"
    "    for _n in ('last_type', 'last_value', 'last_traceback', 'last_exc'):\n"
    "        if hasattr(sys, _n):\n"
    "            delattr(sys, _n)\n"
    "    try:\n"
    "        get_ipython().InteractiveTB.tb = None\n"
    "    except Exception:\n"
    "        pass\n"
    "__blinkvm_forget_error()\n"
    "del __blinkvm_forget_error\n"
)
WARM_PATH_MIN_S = 0.2  # a warm-path step starts only with at least this much of the /warm budget left


def run_warm_error(kc, timeout, alive=None):
    """Runs WARM_ERROR_CODE as a user's raising cell runs (not stored in history; stop_on_error off, so the kernel aborts
    nothing queued after it); True once its idle arrived within timeout, None once alive() says the kernel is gone."""
    msg_id = kc.execute(WARM_ERROR_CODE, silent=False, store_history=False, allow_stdin=False, stop_on_error=False)
    deadline = time.monotonic() + max(0.1, timeout)
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            msg = kc.get_iopub_msg(timeout=min(0.25, remaining))
        except Empty:
            if alive is not None and not alive():
                return None
            continue
        if msg.get("parent_header", {}).get("msg_id") != msg_id:
            continue
        if msg["msg_type"] == "status" and msg["content"].get("execution_state") == "idle":
            return True


def warm_paths(kc, deadline, stop=None, alive=None):
    """After the warm imports, within what is left of the /warm budget: the display path, then one raising cell and the
    forgetting of its error. Each step is best-effort and starts only with WARM_PATH_MIN_S left; once the raising cell
    was sent, the forgetting always follows (a step that runs out of time is still queued ahead of it in the kernel).
    False when it stopped for a run on its way (stop) or a kernel that is gone (alive); a step left out for want of budget
    still counts as done, as it did before these checks."""
    def halted():
        return bool(stop and stop()) or (alive is not None and not alive())

    def budget_left():
        return deadline - time.monotonic() >= WARM_PATH_MIN_S

    if halted():
        return False
    if not budget_left():
        return True
    if run_warm(kc, DISPLAY_WARM_CODE, timeout=deadline - time.monotonic(), alive=alive) is None or halted():
        return False
    if not budget_left():
        return True
    raised = run_warm_error(kc, timeout=deadline - time.monotonic(), alive=alive)
    # Always sent once the raising cell was: with the kernel gone it ends at its first empty poll.
    forgot = run_warm(kc, FORGET_WARM_ERROR_CODE, timeout=max(0.25, deadline - time.monotonic()), alive=alive)
    return raised is not None and forgot is not None


def warm_context(ctx, deadline, contexts, stop=None, imports=(WARM_CODE,)):
    """Runs the imports (one cell each) and the warm paths in ctx's kernel by deadline, stopping between steps once stop()
    says a run is on its way; the caller holds ctx.run_lock. True once the whole warm-up ran.

    A warm-up that runs out of time is never interrupted: a SIGINT mid-import leaves half-imported modules (pandas,
    matplotlib) that break the sandbox's own imports. With no run waiting, the kernel is replaced with a fresh one under
    the same context, so the first cell starts clean (cold, as with no warm-up). With a run waiting, the import is left to
    finish and the run queues behind it in the kernel, which is sooner than a restart and leaves it warm.
    """
    gen, kc = ctx.acquire_client()

    def alive():
        km = ctx.km
        return ctx.generation == gen and km is not None and km.is_alive()

    healthy = False
    timed_out = False
    stopped = False
    try:
        drain_stale(kc)
        for code in imports:
            if (stop and stop()) or not alive():
                stopped = True
                break
            ran = run_warm(kc, code, timeout=deadline - time.monotonic(), alive=alive)
            if ran is None:  # the context was restarted (its new kernel is the restart's) or the kernel died (below)
                stopped = True
                break
            if not ran:
                timed_out = True
                break
        if not timed_out:
            if not stopped and not warm_paths(kc, deadline, stop, alive):
                stopped = True
            healthy = alive()
    finally:
        ctx.release_client(kc, gen, healthy=healthy)
    # A kernel that died under the warm-up (no restart since: same generation) is replaced as a timed-out one is, so a
    # ready clone is not stocked with a dead kernel; a context restarted meanwhile already has its new kernel.
    km = ctx.km
    died = ctx.generation == gen and not (km is not None and km.is_alive())
    if (timed_out or died) and not (stop and stop()):
        try:
            ctx.restart()
        except Exception:  # noqa: BLE001 - a kernel that cannot restart is dropped; execute starts one
            contexts.remove(ctx.id)
    if healthy and not stopped:
        ctx._warmed = True
    return healthy and not stopped


class PendingRuns:
    """How many /execute requests are on their way to a kernel (from before their context is chosen to their end)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.n = 0

    def __enter__(self):
        with self.lock:
            self.n += 1
        return self

    def __exit__(self, *exc):
        with self.lock:
            self.n -= 1

    def any(self):
        with self.lock:
            return self.n > 0


PENDING_RUNS = PendingRuns()


def warm_claimed(ctx, contexts, timeout=None):
    """A pool miss's warm-up: once the claim watcher started the kernel, the same imports and warm paths as /warm, so a
    later first import or figure is warm. It steps aside for the sandbox's own first run: it starts only when no run is
    on its way, and stops between its steps (one module import each) once one is, so that run waits at most for the step
    in progress. True if it ran to its end."""
    if not ctx.run_lock.acquire(blocking=False):
        return False
    try:
        if ctx.removed or ctx.used or ctx._warmed or PENDING_RUNS.any():
            return False
        deadline = time.monotonic() + (WARM_TIMEOUT if timeout is None else float(timeout))
        return warm_context(ctx, deadline, contexts, stop=PENDING_RUNS.any, imports=WARM_IMPORT_STEPS)
    finally:
        ctx.run_lock.release()


def read_first_token_hash(tokens_file=None):
    """Returns the first token SHA-256 in tokens_file (only inside a directory owned by our euid, mode 0700), else None."""
    path = TOKENS_FILE if tokens_file is None else tokens_file
    tokens_dir = os.path.dirname(path) or "/"
    try:
        st = os.lstat(tokens_dir)
    except OSError:
        return None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as f:
            raw = f.read(4096)
    except OSError:
        return None
    for line in raw.decode("ascii", "replace").splitlines():
        h = line.strip().lower()
        if h:
            return h
    return None


CLAIM_STOP = threading.Event()


def reseed_golden_context(ctx, contexts, timeout=5):
    """Rotates a golden-started context's ID and reseeds Python/NumPy PRNGs from fresh VMGenID entropy.

    Caller must hold ctx.run_lock. Falls back to restarting the kernel cleanly if reseed fails, so two sandboxes
    restored from one golden never share a context ID or user-space random state.
    """
    with ctx.state_lock:
        if ctx.removed or not ctx.from_golden:
            return True
    contexts.rotate_id(ctx)
    try:
        gen, kc = ctx.acquire_client()
    except Exception:  # noqa: BLE001 - restart below produces a fresh kernel
        gen, kc = None, None
    ok = False
    if kc is not None:
        if hasattr(kc, "session") and hasattr(kc.session, "session"):
            try:
                kc.session.session = str(uuid.uuid4())
            except Exception:  # noqa: BLE001
                pass

        def alive():
            km = ctx.km
            return ctx.generation == gen and km is not None and km.is_alive()

        try:
            drain_stale(kc)
            ran = run_reseed(kc, RESEED_CODE, timeout=max(0.5, timeout), alive=alive)
            ok = ran is True and alive()
        except Exception:  # noqa: BLE001
            ok = False
        finally:
            ctx.release_client(kc, gen, healthy=ok)
    if ok:
        with ctx.state_lock:
            if ctx.generation == gen:
                ctx.from_golden = False
        return True
    # Reseed failed or kernel died: restart gives a brand-new process with fresh PRNG state.
    if not ctx.removed:
        try:
            ctx.restart()
        except Exception:  # noqa: BLE001 - dropped; next execute starts a fresh kernel
            contexts.remove(ctx.id)
    return False


def warm_golden(contexts=None, timeout=None):
    """Starts and warms the default Python kernel during golden boot so every restored clone starts warm."""
    ctxs = CONTEXTS if contexts is None else contexts
    budget = GOLDEN_WARM_TIMEOUT if timeout is None else float(timeout)
    deadline = time.monotonic() + budget
    try:
        if not ctxs.available("python"):
            return False
        ctx = ctxs.default("python", prewarmed=True, startup_timeout=max(1.0, deadline - time.monotonic()))
        with ctx.run_lock:
            ctx.from_golden = True
            if not warm_context(ctx, deadline, ctxs):
                ctxs.remove(ctx.id)
                return False
            # Pre-touch execute response serialization paths in server.py while building the golden.
            json.dumps(result_event({"text/plain": "42"}, True))
        return True
    except Exception as err:  # noqa: BLE001 - a failed golden warm never blocks the server from starting
        print(f"code-interpreter golden warm failed: {type(err).__name__}: {err}", file=sys.stderr, flush=True)
        with ctxs.lock:
            cid = ctxs.defaults.get("python")
        if cid:
            ctxs.remove(cid)
        return False


def claim_watcher(stop_event=None, contexts=None, tokens_file=None, golden_boot_file=None, poll_interval=None):
    """Fallback for pool misses: reseeds a golden-warmed Python kernel or starts one once /dev/shm/e2b/tokens lands."""
    ctxs = CONTEXTS if contexts is None else contexts
    tfile = TOKENS_FILE if tokens_file is None else tokens_file
    gfile = GOLDEN_BOOT_FILE if golden_boot_file is None else golden_boot_file
    interval = CLAIM_POLL_INTERVAL if poll_interval is None else poll_interval
    while stop_event is None or not stop_event.is_set():
        if not os.path.exists(gfile):
            with ctxs.lock:
                cid = ctxs.defaults.get("python")
                existing = ctxs.by_id.get(cid) if cid else None
            if existing is not None and not existing.from_golden:
                return
            token_hash = read_first_token_hash(tfile)
            if token_hash:
                # startHook writes tokens right before renaming envs.new into envs; if create-env-names is non-empty,
                # wait briefly so the kernel inherits the create's variables without needing a first-execute restart.
                envs_file = os.path.join(os.path.dirname(tfile) or "/", "envs")
                if inherited_create_names() and not os.path.exists(envs_file):
                    for _ in range(10):
                        if os.path.exists(envs_file) or (stop_event is not None and stop_event.is_set()):
                            break
                        time.sleep(0.005)
                with ctxs.lock:
                    cid = ctxs.defaults.get("python")
                    existing = ctxs.by_id.get(cid) if cid else None
                if existing is not None:
                    if not existing.from_golden:
                        return
                    if existing.run_lock.acquire(blocking=False):
                        try:
                            if existing.from_golden and not existing.removed and not existing.used:
                                cenv = create_envs(token_hash)
                                needs_restart = bool(cenv) and any(
                                    starts_kernel(k) and existing._km_env.get(k) != str(v)
                                    for k, v in cenv.items()
                                )
                                if not needs_restart:
                                    reseed_golden_context(existing, ctxs)
                        except Exception:  # noqa: BLE001 - best-effort; /execute reseeds on demand
                            pass
                        finally:
                            existing.run_lock.release()
                    return
                try:
                    ctx = ctxs.default("python", create_envs(token_hash))
                except Exception:  # noqa: BLE001 - best-effort head start; /execute will start on demand
                    return
                try:
                    warm_claimed(ctx, ctxs)
                except Exception:  # noqa: BLE001 - best-effort: a warm-up that fails leaves the kernel cold
                    pass
                return
        if stop_event is not None:
            if stop_event.wait(interval):
                return
        else:
            time.sleep(interval)


def execute(ctx, code, env_vars, token_hash, timeout_ms, emit, client_gone, create_env=None):
    """Runs code in ctx, calling emit(event) for each event; returns when the run has ended."""
    with ctx.run_lock:
        # A run that waited for another may find its context removed, or its caller gone: it starts nothing.
        if ctx.removed or CONTEXTS.get(ctx.id) is not ctx:
            emit({"type": "error", "name": "ContextNotFound", "value": f"context {ctx.id} was removed", "traceback": ""})
            emit({"type": "end_of_execution"})
            return
        if client_gone():
            return
        if create_env is None:
            create_env = create_envs(token_hash)
        try:
            ctx.prepare_for_execute(create_env, contexts=CONTEXTS)
            if ctx.from_golden:
                reseed_golden_context(ctx, CONTEXTS)
            generation, kc = ctx.acquire_client()
        except ContextRemoved:
            emit({"type": "error", "name": "ContextNotFound", "value": f"context {ctx.id} was removed", "traceback": ""})
            emit({"type": "end_of_execution"})
            return
        healthy = False
        try:
            drain_stale(kc)
            values = dict(create_env)
            values.update({k: v for k, v in (env_vars or {}).items() if isinstance(k, str)})
            previous = None
            if env_vars:
                snap = env_snapshot_code(ctx.language, list(env_vars))
                if snap:
                    try:
                        previous = snapshot_values(run_silent(kc, snap, wait_after_idle=ctx.language == "r"))
                    except (ValueError, IndexError):
                        previous = None
            if client_gone():
                return
            setup = env_code(ctx.language, values)
            if setup:
                run_silent(kc, setup)

            msg_id = kc.execute(code, store_history=True, allow_stdin=False, stop_on_error=True)
            deadline = time.monotonic() + timeout_ms / 1000 if timeout_ms else None
            ended = None
            barrier = None  # the kernel_info request whose idle ends a Deno run
            barrier_deadline = None
            barrier_aborted = False
            last_gone_check = time.monotonic()

            def gone_now(poll=True):
                try:
                    return client_gone(poll)
                except TypeError:
                    return client_gone()

            while True:
                now = time.monotonic()
                if barrier_deadline is not None and (
                    now > barrier_deadline
                    or ctx.generation != generation
                    or client_gone()
                    or (deadline is not None and now > deadline)
                ):
                    barrier_aborted = True
                    break  # the run already finished: only the wait for its late output ends
                if ctx.generation != generation:
                    ended = {"type": "error", "name": "Restarted", "value": "the context was restarted during the run", "traceback": ""}
                    break
                if deadline is not None and now > deadline:
                    interrupt(ctx)
                    ended = {"type": "error", "name": "TimeoutError", "value": f"execution exceeded {timeout_ms} ms", "traceback": ""}
                    drain_until_idle(kc, msg_id, 5)
                    break
                if gone_now(poll=now - last_gone_check >= 0.1):
                    interrupt(ctx)
                    drain_until_idle(kc, msg_id, 5)
                    break
                if now - last_gone_check >= 0.1:
                    last_gone_check = now
                try:
                    msg = kc.get_iopub_msg(timeout=0.25)
                except Empty:
                    last_gone_check = time.monotonic()
                    if client_gone():
                        interrupt(ctx)
                        drain_until_idle(kc, msg_id, 5)
                        break
                    if ctx.km is None or not ctx.km.is_alive():
                        if ctx.generation != generation:
                            continue
                        ended = {"type": "error", "name": "KernelDied", "value": "the kernel exited during the run", "traceback": ""}
                        break
                    continue
                parent = msg.get("parent_header", {}).get("msg_id")
                if barrier is not None and parent == barrier:
                    if msg["msg_type"] == "status" and msg["content"].get("execution_state") == "idle":
                        break
                    continue
                if parent != msg_id:
                    continue
                kind, content = msg["msg_type"], msg["content"]
                if kind == "execute_input":
                    emit({"type": "number_of_executions", "execution_count": content.get("execution_count")})
                elif kind == "stream":
                    name = "stderr" if content.get("name") == "stderr" else "stdout"
                    emit({"type": name, "text": content.get("text", ""), "timestamp": now_iso()})
                elif kind == "execute_result":
                    emit(result_event(content.get("data"), True, ctx.kernel_name == "deno"))
                elif kind == "display_data":
                    emit(result_event(content.get("data"), False, ctx.kernel_name == "deno"))
                elif kind == "error":
                    emit({
                        "type": "error",
                        "name": content.get("ename", ""),
                        "value": content.get("evalue", ""),
                        "traceback": ANSI.sub("", "\n".join(content.get("traceback") or [])),
                    })
                elif kind == "status" and content.get("execution_state") == "idle":
                    if ctx.kernel_name != "deno":
                        break
                    if barrier is None:
                        barrier = kc.kernel_info()
                        barrier_deadline = time.monotonic() + BARRIER_SECONDS
                if gone_now(poll=False):
                    interrupt(ctx)
                    drain_until_idle(kc, msg_id, 5)
                    break
            if ended is not None:
                emit(ended)
            if previous and ctx.generation == generation and ctx.km is not None and ctx.km.is_alive():
                restore = env_code(ctx.language, previous)
                if restore:
                    run_silent(kc, restore)
            if ended is None and not barrier_aborted and not client_gone() and ctx.generation == generation:
                healthy = True
        finally:
            ctx.release_client(kc, generation, healthy=healthy)
    emit({"type": "end_of_execution"})


def interrupt(ctx):
    km = ctx.km
    if km is not None:
        try:
            km.interrupt_kernel()
        except Exception:  # noqa: BLE001 - a kernel already gone needs no interrupt
            pass


def drain_until_idle(kc, msg_id, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            msg = kc.get_iopub_msg(timeout=0.25)
        except Empty:
            continue
        if msg.get("parent_header", {}).get("msg_id") == msg_id and msg["msg_type"] == "status" and msg["content"].get("execution_state") == "idle":
            return


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "blinkvm-code-interpreter"
    # Disable Nagle's algorithm so small chunked NDJSON frames flush immediately over loopback TCP / guestmux.
    disable_nagle_algorithm = True

    def log_message(self, fmt, *args):  # quiet: the sandbox's logs are its user's
        pass

    def reply(self, status, body, content_type="application/json"):
        data = body if isinstance(body, bytes) else (json.dumps(body) if content_type == "application/json" else body).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type if content_type != "text/plain" else "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            raw = b""
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    break
                if len(raw) + size > MAX_BODY:
                    raise ValueError("body too large")
                raw += self.rfile.read(size)
                self.rfile.readline()
        else:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise ValueError("body too large")
            raw = self.rfile.read(n) if n else b""
        return json.loads(raw) if raw.strip() else {}

    def token_hash(self):
        return (self.headers.get("X-Access-Token") or "").strip().lower()

    def do_GET(self):
        if self.path == "/health":
            return self.reply(200, "OK")
        if self.path == "/contexts":
            CONTEXTS.ensure_reseeded("python")
            CONTEXTS.ensure_defaults(create_envs(self.token_hash()))
            return self.reply(200, [c.view() for c in CONTEXTS.all()])
        return self.reply(404, "Not found", "text/plain")

    def do_DELETE(self):
        m = re.fullmatch(r"/contexts/([^/]+)", self.path)
        if not m:
            return self.reply(404, "Not found", "text/plain")
        if not CONTEXTS.remove(m.group(1)):
            return self.reply(404, f"Context {m.group(1)} not found", "text/plain")
        return self.reply(200, None)

    def do_POST(self):
        try:
            body = self.body()
        except ValueError:
            self.close_connection = True
            return self.reply(400, "Body must be JSON", "text/plain")
        if not isinstance(body, dict):
            return self.reply(400, "Body must be a JSON object", "text/plain")
        if self.path == "/warm":
            if os.path.exists(GOLDEN_BOOT_FILE):
                return self.reply(409, "Warm refused during golden boot", "text/plain")
            try:
                res = CONTEXTS.warm()
            except TimeoutError as err:
                return self.reply(504, str(err), "text/plain")
            except (LookupError, KernelStartError) as err:
                return self.reply(500, f"Failed to warm python context: {err}", "text/plain")
            except Exception as err:  # noqa: BLE001 - a broken channel answers, never an empty reply
                return self.reply(500, f"Failed to warm python context: {type(err).__name__}: {err}", "text/plain")
            CLAIM_STOP.set()
            return self.reply(200, res)
        if self.path == "/contexts":
            try:
                ctx = CONTEXTS.create(body.get("language"), body.get("cwd"), create_envs(self.token_hash()))
            except LookupError:
                return self.reply(500, f"Failed to create context: no kernel for language {body.get('language')!r}", "text/plain")
            except KernelStartError as err:
                return self.reply(500, f"Failed to create context: {err}", "text/plain")
            return self.reply(200, ctx.view())
        m = re.fullmatch(r"/contexts/([^/]+)/restart", self.path)
        if m:
            ctx = CONTEXTS.get(m.group(1))
            if ctx is None:
                return self.reply(404, f"Context {m.group(1)} not found", "text/plain")
            ctx.restart()
            return self.reply(200, None)
        if self.path == "/execute":
            return self.execute(body)
        return self.reply(404, "Not found", "text/plain")

    def execute(self, body):
        code = body.get("code")
        if not isinstance(code, str):
            return self.reply(400, "code must be a string", "text/plain")
        cid, language = body.get("context_id"), body.get("language")
        if cid and language:
            return self.reply(400, "Give context_id or language, not both", "text/plain")
        with PENDING_RUNS:
            return self.execute_counted(body, cid, language, code)

    def execute_counted(self, body, cid, language, code):
        token_hash = self.token_hash()
        create_env = create_envs(token_hash)
        if cid:
            ctx = CONTEXTS.get(cid)
            if ctx is None:
                return self.reply(404, f"Context {cid} not found", "text/plain")
        else:
            try:
                ctx = CONTEXTS.default(language, create_env)
            except LookupError:
                return self.reply(500, f"Failed to create context: no kernel for language {language!r}", "text/plain")
            except KernelStartError as err:
                return self.reply(500, f"Failed to create context: {err}", "text/plain")
        env_vars = body.get("env_vars") or {}
        if not isinstance(env_vars, dict):
            return self.reply(400, "env_vars must be an object", "text/plain")
        timeout_ms = body.get("timeout_ms")
        if timeout_ms is not None and (not isinstance(timeout_ms, (int, float)) or timeout_ms <= 0):
            return self.reply(400, "timeout_ms must be a positive number", "text/plain")

        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        gone = threading.Event()

        def emit(ev):
            if gone.is_set():
                return
            line = (json.dumps(ev) + "\n").encode()
            try:
                self.wfile.write(b"%x\r\n%s\r\n" % (len(line), line))
                self.wfile.flush()
            except OSError:
                gone.set()

        def client_gone(poll=True):
            # A client that hung up shows as a readable socket with nothing to read.
            if gone.is_set():
                return True
            if not poll:
                return False
            try:
                readable, _, _ = select.select([self.connection], [], [], 0)
                if readable and not self.connection.recv(1, socket.MSG_PEEK):
                    gone.set()
            except (OSError, ValueError):
                gone.set()
            return gone.is_set()

        try:
            execute(ctx, code, env_vars, token_hash, timeout_ms, emit, client_gone, create_env=create_env)
        except Exception as err:  # noqa: BLE001 - the stream ends with the failure, never half-open
            emit({"type": "error", "name": type(err).__name__, "value": str(err), "traceback": ""})
            emit({"type": "end_of_execution"})
        if gone.is_set():
            self.close_connection = True
        else:
            try:
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except OSError:
                self.close_connection = True


def main():
    os.makedirs(RUNTIME, mode=0o700, exist_ok=True)
    os.chmod(RUNTIME, 0o700)
    if GOLDEN_WARM and os.path.exists(GOLDEN_BOOT_FILE):
        warm_golden()
    threading.Thread(target=claim_watcher, args=(CLAIM_STOP,), name="claim-watcher", daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    print(f"code-interpreter server on :{PORT}", file=sys.stderr, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
