from __future__ import annotations

import pytest
from agents.sandbox.manifest import Manifest
from agents.sandbox.session.sandbox_client import BaseSandboxClientOptions
from agents.sandbox.snapshot import NoopSnapshotSpec
from pydantic import ValidationError

import blinkvm_openai_agents
from blinkvm_openai_agents import BlinkVMSandboxClient, BlinkVMSandboxClientOptions, BlinkVMSandboxSessionState


def test_public_exports() -> None:
    assert set(blinkvm_openai_agents.__all__) == {
        "BlinkVMSandboxClient",
        "BlinkVMSandboxClientOptions",
        "BlinkVMSandboxSession",
        "BlinkVMSandboxSessionState",
    }


def test_options_parse_by_type_and_reject_unknown_fields() -> None:
    parsed = BaseSandboxClientOptions.parse({"type": "blinkvm", "template": "py", "lifetime_s": 600})
    assert isinstance(parsed, BlinkVMSandboxClientOptions)
    assert parsed.template == "py"
    assert parsed.lifetime_s == 600
    with pytest.raises(ValidationError):
        BlinkVMSandboxClientOptions(image="python:3.12")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        BlinkVMSandboxClientOptions(lifetime_s=0)


def test_state_round_trips_through_the_client() -> None:
    client = BlinkVMSandboxClient(api_key="odr_test")
    state = BlinkVMSandboxSessionState(
        manifest=Manifest(),
        snapshot=NoopSnapshotSpec().build("s"),
        sandbox_id="sbx-1",
        template="py",
        envs={"A": "1"},
    )

    payload = client.serialize_session_state(state)
    restored = client.deserialize_session_state(payload)

    assert isinstance(restored, BlinkVMSandboxSessionState)
    assert restored.sandbox_id == "sbx-1"
    assert restored.envs == {"A": "1"}
    assert "odr_test" not in str(payload)


async def test_mounts_are_refused_before_any_sandbox_is_created() -> None:
    from agents.sandbox.entries import InContainerMountStrategy, RcloneMountPattern, S3Mount

    mount = S3Mount(bucket="b", mount_strategy=InContainerMountStrategy(pattern=RcloneMountPattern()))
    manifest = Manifest(entries={"data": mount})
    with pytest.raises(ValueError, match="mounts"):
        await BlinkVMSandboxClient(api_key="odr_test").create(manifest=manifest, snapshot=NoopSnapshotSpec())
