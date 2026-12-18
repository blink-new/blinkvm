"""A free trial's refusals (any ``trial_*`` code, whatever the status) raise TrialError with the fix and the claim
command, from the native client and from the ``Sandbox`` API's error mapping."""
import httpx
import pytest

from blinkvm import SandboxClient, SandboxError, SandboxException, TrialError, TrialException
from blinkvm._errors import RateLimitException, map_error

FIX = "Run `npx -y @blinkdotnew/blinkvm claim` and open the link."


def _refuse(status: int, code: str):
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json={"error": {"code": code, "message": "the trial is out of sandbox-minutes",
                                                      "fix": FIX}})
    return handler


@pytest.mark.parametrize("status,code", [(402, "trial_compute_exhausted"), (410, "trial_expired"),
                                         (409, "trial_claimed"), (403, "trial_feature_unavailable"),
                                         (503, "trial_capacity"), (503, "trials_paused"),
                                         (503, "trials_daily_limit")])
def test_native_client_raises_trial_error(status, code):
    c = SandboxClient("https://c.example", "odr_trial_key", transport=httpx.MockTransport(_refuse(status, code)),
                      retries=0)
    with pytest.raises(TrialError) as ei:
        c.usage()
    c.close()
    e = ei.value
    assert isinstance(e, SandboxException) and isinstance(e, SandboxError)
    assert e.status == status and e.code == code and e.fix == FIX
    assert e.claim_command == "blinkvm claim"
    assert TrialException is TrialError


def test_map_error_turns_a_trial_refusal_into_trial_error():
    raw = SandboxError(402, "trial_compute_exhausted", "out of minutes", fix=FIX)
    out = map_error(raw)
    assert type(out) is TrialError
    assert out.status == 402 and out.code == "trial_compute_exhausted" and out.fix == FIX
    assert out.__cause__ is raw
    assert type(map_error(SandboxError(503, "trials_paused", "paused"))) is TrialError
    # Other codes keep their classes, even ones that only start like a trial's.
    assert type(map_error(SandboxError(400, "trialx", "x"))) is not TrialError
    assert type(map_error(SandboxError(429, "rate_limited", "slow down"))) is RateLimitException
