#!/usr/bin/env python3
"""Checks a running code-interpreter server over plain HTTP: every route, a run's events, contexts and their limits.

  python3 selftest.py [BASE_URL] [--header 'Name: value']...

BASE_URL is the server (default http://127.0.0.1:49999), or a sandbox's port 49999 through the controller
(https://<controller>/v1/sandboxes/<id>/ports/49999) with an Authorization header. It prints one line a check and exits
non-zero when any fails.
"""

import json
import sys
import threading
import time
import urllib.error
import urllib.request

args = sys.argv[1:]
BASE = "http://127.0.0.1:49999"
HEADERS = {}
while args:
    a = args.pop(0)
    if a == "--header":
        k, _, v = args.pop(0).partition(":")
        HEADERS[k.strip()] = v.strip()
    else:
        BASE = a.rstrip("/")

failures = []


def call(method, path, body=None, timeout=120):
    req = urllib.request.Request(BASE + path, method=method, data=None if body is None else json.dumps(body).encode())
    for k, v in HEADERS.items():
        req.add_header(k, v)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def run(code, **kw):
    t0 = time.monotonic()
    status, text = call("POST", "/execute", {"code": code, **kw})
    events = [json.loads(line) for line in text.splitlines() if line.strip()] if status == 200 else []
    return status, events, text, time.monotonic() - t0


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  ({detail[:300]})"), flush=True)
    if not ok:
        failures.append(name)


def kinds(events):
    return [e["type"] for e in events]


def stdout(events):
    return "".join(e["text"] for e in events if e["type"] == "stdout")


def main_result(events):
    return next((e for e in events if e["type"] == "result" and e.get("is_main_result")), None)


s, body = call("GET", "/health")
check("health answers OK", s == 200 and json.loads(body) == "OK", f"{s} {body}")

s, body = call("POST", "/warm")
warm_info = json.loads(body) if s == 200 else {}
check("warm starts the default python kernel", s == 200 and warm_info.get("status") == "ok", f"{s} {body}")
s, body = call("POST", "/warm")
warm_info2 = json.loads(body) if s == 200 else {}
check("warm is idempotent", s == 200 and warm_info2.get("already_warm") is True, f"{s} {body}")

s, ev, raw, dt = run("print('hello'); sorted(k for k in ('numpy', 'pandas', 'matplotlib', '__blinkvm_warm') if k in globals())")
ec = next((e.get("execution_count") for e in ev if e["type"] == "number_of_executions"), None)
check("print streams stdout", s == 200 and stdout(ev) == "hello\n" and kinds(ev)[-1] == "end_of_execution", raw)
check("first execution_count is 1 after warm", ec == 1, f"got {ec}: {raw}")
check("warm leaves no module names in globals()", (main_result(ev) or {}).get("text") == "[]", raw)
print(f"     first run took {dt * 1000:.0f} ms (warmed kernel)")

s, ev, raw, dt = run("1 + 1")
r = main_result(ev)
check("an expression is the main result", r is not None and r.get("text") == "2", raw)
print(f"     warm run took {dt * 1000:.0f} ms")

s, ev, raw, _ = run("import sys; sys.stderr.write('oops\\n')")
check("stderr streams", any(e["type"] == "stderr" and e["text"] == "oops\n" for e in ev), raw)

s, ev, raw, _ = run("1/0")
err = next((e for e in ev if e["type"] == "error"), None)
check("an exception is an error event", err is not None and err["name"] == "ZeroDivisionError" and "division by zero" in err["value"] and isinstance(err["traceback"], str), raw)

run("x = 41")
s, ev, raw, _ = run("x + 1")
check("state persists between runs", (main_result(ev) or {}).get("text") == "42", raw)

s, ev, raw, _ = run("import os; print(os.environ.get('MY_VAR'))", env_vars={"MY_VAR": "from-env"})
check("env_vars reach the run", stdout(ev) == "from-env\n", raw)
s, ev, raw, _ = run("import os; print(os.environ.get('MY_VAR'))")
check("env_vars last one run", stdout(ev) == "None\n", raw)
s, ev, raw, _ = run("import os; print(os.environ.get('GREETING'))", env_vars={"GREETING": "hello 🌍 'quoted' \\ end"})
check("env_vars keep any character", stdout(ev) == "hello 🌍 'quoted' \\ end\n", raw)
s, ev, raw, _ = run("import time; print(time.tzname[0])", env_vars={"TZ": "Asia/Tokyo"})
check("TZ env_var calls tzset()", stdout(ev) == "JST\n", raw)

s, ev, raw, _ = run("from IPython.display import display, HTML; display(HTML('<b>x</b>')); 'done'")
disp = [e for e in ev if e["type"] == "result" and not e.get("is_main_result")]
check("display() is a result that is not the main one", disp and disp[0].get("html") == "<b>x</b>" and (main_result(ev) or {}).get("text") == "'done'", raw)

s, ev, raw, _ = run("import matplotlib.pyplot as plt; plt.plot([1, 2, 3]); plt.show()")
check("a matplotlib figure is a png result", any(e["type"] == "result" and e.get("png") for e in ev), raw[:300])

s, body = call("POST", "/contexts", {"language": "python", "cwd": "/tmp"})
ctx = json.loads(body) if s == 200 else {}
check("a context is created", s == 200 and ctx.get("language") == "python" and ctx.get("cwd") == "/tmp" and ctx.get("id"), body)
cid = ctx.get("id", "")
s, ev, raw, _ = run("import os; os.getcwd()", context_id=cid)
check("a context runs in its cwd", (main_result(ev) or {}).get("text") == "'/tmp'", raw)
s, ev, raw, _ = run("'x' in globals()", context_id=cid)
check("contexts do not share state", (main_result(ev) or {}).get("text") == "False", raw)

s, body = call("GET", "/contexts")
listed = json.loads(body) if s == 200 else []
check("contexts are listed", s == 200 and any(c["id"] == cid for c in listed) and any(c["language"] == "python" for c in listed), body)

run("y = 1", context_id=cid)
s, body = call("POST", f"/contexts/{cid}/restart")
check("a context restarts", s == 200, body)
s, ev, raw, _ = run("'y' in globals()", context_id=cid)
check("a restart clears the context's state", (main_result(ev) or {}).get("text") == "False", raw)

holder = {}
t = threading.Thread(target=lambda: holder.update(r=run("import time; time.sleep(30)", context_id=cid)))
t.start()
time.sleep(2)
call("POST", f"/contexts/{cid}/restart")
t.join(60)
ev = holder.get("r", (0, [], "", 0))[1]
check("a restart mid-run ends it with Restarted", any(e["type"] == "error" and e["name"] == "Restarted" for e in ev) and kinds(ev)[-1:] == ["end_of_execution"], holder.get("r", ("", "", ""))[2])

s, ev, raw, dt = run("import time; time.sleep(30)", context_id=cid, timeout_ms=1500)
check("timeout_ms ends a run with TimeoutError", any(e["type"] == "error" and e["name"] == "TimeoutError" for e in ev) and dt < 15, f"{dt:.1f}s {raw}")
s, ev, raw, _ = run("1 + 2", context_id=cid)
check("the context runs again after a timeout", (main_result(ev) or {}).get("text") == "3", raw)

s, ev, raw, _ = run("import os; os.kill(os.getpid(), 9)", context_id=cid)
check("a kernel that dies ends the run with KernelDied", any(e["type"] == "error" and e["name"] == "KernelDied" for e in ev), raw)
s, ev, raw, _ = run("2 + 2", context_id=cid)
check("the context runs again after its kernel died", (main_result(ev) or {}).get("text") == "4", raw)

s, body = call("DELETE", f"/contexts/{cid}")
check("a context is removed", s == 200, body)
s, ev, raw, _ = run("1", context_id=cid)
check("a removed context is not found", s == 404 and "not found" in raw, raw)

s, ev, raw, _ = run("1", context_id="nope")
check("an unknown context answers 404", s == 404, raw)
s, ev, raw, _ = run("x", language="cobol")
check("an unknown language answers 500", s == 500 and raw.startswith("Failed to create context"), raw)

s, ev, raw, _ = run("echo $BASH_VAR", language="bash", env_vars={"BASH_VAR": "it's set"})
if s == 200:
    check("env_vars reach a bash run", stdout(ev) == "it's set\n", raw)
    s, ev, raw, _ = run("echo \"[${BASH_VAR-unset}]\"", language="bash")
    check("bash env_vars last one run", stdout(ev) == "[unset]\n", raw)

for lang, code, want in (
    ("bash", "echo bash-ok", "bash-ok\n"),
    ("javascript", "console.log('js-ok')", "js-ok\n"),
    ("javascript", "console.log(require('crypto').createHash('sha256').update('x').digest('hex').slice(0, 8))", "2d711642\n"),
    ("javascript", "console.log(Buffer.from('hi').toString('hex'), typeof global.setImmediate)", "6869 function\n"),
    ("typescript", "const n: number = 5; console.log(n * 2)", "10\n"),
    ("r", "cat('r-ok\\n')", "r-ok\n"),
    ("java", 'System.out.println("java-ok");', "java-ok\n"),
):
    s, ev, raw, _ = run(code, language=lang)
    check(f"{lang} runs: {code[:40]}", s == 200 and stdout(ev) == want, f"{s} {raw}")

for lang, read in (("javascript", "console.log(Deno.env.get('LANG_VAR') ?? 'unset')"), ("r", "cat(Sys.getenv('LANG_VAR', unset = 'unset'), '\\n', sep = '')")):
    s, ev, raw, _ = run(read, language=lang, env_vars={"LANG_VAR": "set 🌍"})
    check(f"env_vars reach a {lang} run", stdout(ev) == "set 🌍\n", raw)
    s, ev, raw, _ = run(read, language=lang)
    check(f"{lang} env_vars last one run", stdout(ev) == "unset\n", raw)

s, ev, raw, _ = run("1 + 1", language="javascript")
check("a javascript result's text has no terminal colours", (main_result(ev) or {}).get("text") == "2", raw)

# JavaScript contexts started at once each get a working kernel (Deno kernels starting together could crash one).
made = [None] * 4
starters = [threading.Thread(target=lambda i=i: made.__setitem__(i, call("POST", "/contexts", {"language": "javascript"}))) for i in range(4)]
for t in starters:
    t.start()
for t in starters:
    t.join(180)
ids = [json.loads(b)["id"] for s, b in (m or (0, "") for m in made) if s == 200]
outs = [stdout(run(f"console.log({i})", context_id=c)[1]) for i, c in enumerate(ids)]
check("javascript contexts started at once all run", len(ids) == 4 and outs == [f"{i}\n" for i in range(4)], f"{made} {outs}")
for c in ids:
    call("DELETE", f"/contexts/{c}")

print(f"{'ALL PASS' if not failures else str(len(failures)) + ' FAILED: ' + ', '.join(failures)}")
sys.exit(1 if failures else 0)
