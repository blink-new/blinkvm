"""serve-local's SDK check (servelocal_sdk_test.go): the Python SDK's quickstart and lifecycle against
odr-hostd serve-local, with nothing set but BLINK_SANDBOX_URL and BLINK_SANDBOX_API_KEY."""

import time

from blinkvm import CommandExitException, Sandbox, SandboxNotFoundException, SandboxQuery, SandboxState

HELLO = 'print("hello from blinkvm")\n'


def listed(query=None):
    ids = []
    pages = Sandbox.list(query=query, limit=1)
    while pages.has_next:
        ids += [s.sandbox_id for s in pages.next_items()]
    return ids


# A plain create takes the default template.
sbx = Sandbox.create()
sid = sbx.sandbox_id
info = sbx.get_info()
assert info.state == SandboxState.RUNNING, info
assert info.template_id == "default", info

sbx.files.write("/home/user/hello.py", HELLO)
assert sbx.files.read("/home/user/hello.py") == HELLO
run = sbx.commands.run("python3 hello.py", cwd="/home/user")
assert run.exit_code == 0 and run.stdout == "hello from blinkvm\n", run
try:
    sbx.commands.run("echo oops >&2; exit 3")
    raise AssertionError("a failing command raised nothing")
except CommandExitException as e:
    assert e.exit_code == 3 and "oops" in e.stderr, e

sbx.set_timeout(600)
end = Sandbox.get_info(sid).end_at.timestamp()
assert end > time.time() + 540, end

# Pause, read it paused, then resume it; Sandbox.connect resumes a paused sandbox.
sbx.pause()
assert Sandbox.get_info(sid).state == SandboxState.PAUSED
assert sid in listed(SandboxQuery(state=[SandboxState.PAUSED]))
back = Sandbox.connect(sid)
assert back.get_info().state == SandboxState.RUNNING
assert back.files.read("/home/user/hello.py") == HELLO
Sandbox.pause(sid)
again = Sandbox.resume(sid)
assert again.get_info().state == SandboxState.RUNNING

# A create with options; the template named "default" is the same template.
opts = Sandbox.create(allow_internet_access=False, timeout=120, envs={"GREETING": "hi"}, metadata={"app": "sdk-check"})
named = Sandbox.create("default")
opts_info = opts.get_info()
assert opts_info.metadata == {"app": "sdk-check"}, opts_info
assert (opts_info.network or {}).get("mode") == "none", opts_info
assert opts.commands.run("echo $GREETING").stdout == "hi\n"
assert named.get_info().template_id == "default"

# The list pages (one sandbox a page here) and filters on metadata.
everything = listed()
for s in (sid, opts.sandbox_id, named.sandbox_id):
    assert s in everything, (s, everything)
assert listed(SandboxQuery(metadata={"app": "sdk-check"})) == [opts.sandbox_id]

assert named.kill() is True
assert Sandbox.kill(opts.sandbox_id) is True
assert back.kill() is True
assert Sandbox.kill(sid) is False
try:
    Sandbox.get_info(sid)
    raise AssertionError("a killed sandbox still reads")
except SandboxNotFoundException:
    pass
assert listed() == []
print("OK python")
