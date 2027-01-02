from __future__ import annotations

from pathlib import Path

import pytest
from inspect_ai.util import ComposeConfig, ComposeService

from inspect_blinkvm import _config


def test_no_config_uses_the_default_image() -> None:
    assert _config.resolve(None) == _config.SandboxSpec()


def test_a_dockerfile_builds_from_its_folder(tmp_path: Path) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM python:3.12-slim\n")
    spec = _config.resolve(str(dockerfile))
    assert spec.dockerfile == str(dockerfile)
    assert spec.context == str(tmp_path)


def test_compose_image_environment_and_resources(tmp_path: Path) -> None:
    compose = tmp_path / "compose.yaml"
    compose.write_text(
        "services:\n"
        "  default:\n"
        "    image: python:3.12-slim\n"
        "    user: agent\n"
        "    working_dir: /work\n"
        "    environment: [A=1, B=two]\n"
        "    cpus: 1.5\n"
        "    mem_limit: 2g\n"
        "    ports: ['8080:80', '9000/udp', '7000-7002:7000-7002', 3000]\n"
        "x-blinkvm:\n"
        "  timeout: 600\n"
        "  envs: {B: three}\n"
        "  metadata: {team: evals}\n"
    )
    spec = _config.resolve(str(compose))
    assert spec.image == "python:3.12-slim"
    assert spec.user == "agent"
    assert spec.workdir == "/work"
    assert spec.envs == {"A": "1", "B": "three"}
    assert (spec.cpu_count, spec.memory_mb) == (2, 2048)
    assert spec.timeout == 600.0
    assert spec.metadata == {"team": "evals"}
    assert spec.ports == [80, 3000]


def test_compose_build_resolves_the_dockerfile_and_context(tmp_path: Path) -> None:
    (tmp_path / "ctx").mkdir()
    (tmp_path / "ctx" / "Dockerfile.eval").write_text("FROM alpine\n")
    compose = tmp_path / "compose.yaml"
    compose.write_text("services:\n  default:\n    build:\n      context: ctx\n      dockerfile: Dockerfile.eval\n")
    spec = _config.resolve(str(compose))
    assert spec.dockerfile == str(tmp_path / "ctx" / "Dockerfile.eval")
    assert spec.context == str(tmp_path / "ctx")


def test_compose_template_extension_skips_the_build() -> None:
    config = ComposeConfig.model_validate(
        {
            "services": {"default": {"image": "ignored"}},
            "x-blinkvm": {"template": "my-eval", "size": "blink-4vcpu", "allow_internet_access": False},
        }
    )
    spec = _config.resolve(config)
    assert (spec.template, spec.image, spec.size, spec.allow_internet_access) == (
        "my-eval",
        None,
        "blink-4vcpu",
        False,
    )


def test_deploy_limits_win_over_service_level_resources() -> None:
    config = ComposeConfig.model_validate(
        {
            "services": {
                "default": {
                    "image": "alpine",
                    "cpus": 8,
                    "deploy": {"resources": {"limits": {"cpus": "0.5", "memory": "512m"}}},
                }
            }
        }
    )
    spec = _config.resolve(config)
    assert (spec.cpu_count, spec.memory_mb) == (1, 512)


def test_several_services_are_refused() -> None:
    config = ComposeConfig(services={"default": ComposeService(image="alpine"), "db": ComposeService(image="postgres")})
    with pytest.raises(ValueError, match="one service per sample"):
        _config.resolve(config)


def test_a_missing_dockerfile_is_reported(tmp_path: Path) -> None:
    compose = tmp_path / "compose.yaml"
    compose.write_text("services:\n  default:\n    build: missing\n")
    with pytest.raises(FileNotFoundError):
        _config.resolve(str(compose))


def test_a_service_needs_an_image_or_a_build() -> None:
    with pytest.raises(ValueError, match="image"):
        _config.resolve(ComposeConfig(services={"default": ComposeService()}))


def test_memory_sizes() -> None:
    assert _config.memory_mb("512m") == 512
    assert _config.memory_mb("1.5gb") == 1536
    assert _config.memory_mb("2048k") == 2
    with pytest.raises(ValueError):
        _config.memory_mb("lots")


def test_unrecognized_config_is_refused() -> None:
    with pytest.raises(ValueError, match="Unrecognized"):
        _config.resolve("notes.txt")
