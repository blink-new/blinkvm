"""A team with no card (402 payment_method_required) gets one clean error: its message starts with the fix and the
billing link, and the traceback is the caller's line and that error, from the blocking and the async API alike."""

import asyncio
import traceback

import httpx
import pytest

from blinkvm import AsyncSandbox, PaymentRequiredException, Sandbox, SandboxError, SandboxException
from blinkvm import _sandbox as A
from blinkvm._errors import AuthenticationException, map_error

BILLING = "https://app.blinkvm.dev/app/billing?team=t1&card=add"
FIX = f"Add a card at {BILLING} (you won't be charged now). Sandboxes and CI jobs start within seconds of saving it."
MESSAGE = "this team needs a card on file to start sandboxes and CI jobs"


@pytest.fixture
def card_gate(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(402, json={"error": {"code": "payment_method_required", "message": MESSAGE, "fix": FIX,
                                                   "billingUrl": BILLING}})

    def client(self):
        return httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(handler))
    monkeypatch.setattr(A._Http, "client", client)


def _check(e: BaseException) -> None:
    assert isinstance(e, PaymentRequiredException)
    assert isinstance(e, SandboxException) and isinstance(e, SandboxError)
    assert (e.status, e.code, e.fix, e.message) == (402, "payment_method_required", FIX, MESSAGE)
    # The message leads with the fix and the billing link; the API's own words follow.
    assert str(e).startswith(f"Add a card at {BILLING}")
    assert str(e) == f"{FIX} (402 payment_method_required: {MESSAGE})"
    # One error, no chained copy of it, and no SDK-internal frames.
    assert e.__cause__ is None and e.__suppress_context__
    text = "".join(traceback.format_exception(type(e), e, e.__traceback__))
    assert text.count("Traceback") == 1
    assert "direct cause" not in text and "During handling" not in text
    for internal in ("concurrent/futures", "run_coroutine_threadsafe", "_sandbox.py\", line", "_request"):
        assert internal not in text, (internal, text)
    assert text.rstrip().splitlines()[-1].startswith("blinkvm._errors.PaymentRequiredException: Add a card at ")
    # At most two short frames: the caller's line and the SDK line that raised it.
    assert text.count('  File "') <= 3, text


def test_blocking_create_raises_one_clean_error(card_gate):
    with pytest.raises(PaymentRequiredException) as ei:
        Sandbox.create(api_key="odr_x", api_url="https://api.example.test")
    _check(ei.value)


def test_async_create_raises_one_clean_error(card_gate):
    async def go():
        with pytest.raises(PaymentRequiredException) as ei:
            await AsyncSandbox.create(api_key="odr_x", api_url="https://api.example.test")
        return ei.value
    _check(asyncio.run(go()))


def test_map_error_402_without_a_fix_keeps_the_api_wording():
    raw = SandboxError(402, "insufficient_credits", "balance is $0")
    out = map_error(raw)
    assert type(out) is PaymentRequiredException
    assert str(out) == "402 insufficient_credits: balance is $0"
    assert out.__cause__ is raw  # map_error itself keeps the cause; the public call boundary drops it


def test_other_errors_keep_their_classes_and_wording():
    out = map_error(SandboxError(401, "unauthorized", "invalid key", fix="Create a key."))
    assert type(out) is AuthenticationException
    assert str(out) == "401 unauthorized: invalid key Fix: Create a key."


def test_calls_inside_a_public_call_keep_their_causes(monkeypatch):
    """Only the outermost public call trims: the SDK reads ``__cause__`` of errors from calls it makes itself."""
    seen = []

    async def inner():
        raise map_error(SandboxError(404, "not_found", "sandbox not found"), "sandbox")

    from blinkvm._errors import api_entry

    wrapped_inner = api_entry(inner)

    async def outer():
        try:
            await wrapped_inner()
        except SandboxError as e:
            seen.append(e.__cause__)
            raise

    with pytest.raises(SandboxError) as ei:
        asyncio.run(api_entry(outer)())
    assert isinstance(seen[0], SandboxError)  # whole inside
    assert ei.value.__cause__ is None  # trimmed at the boundary
