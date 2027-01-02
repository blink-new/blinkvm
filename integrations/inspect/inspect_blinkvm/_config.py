"""Turn an Inspect sandbox config (none, a Dockerfile, or a single-service compose file) into BlinkVM settings."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from inspect_ai.util import (
    ComposeBuild,
    ComposeConfig,
    ComposeService,
    SandboxEnvironmentConfigType,
    is_compose_yaml,
    is_dockerfile,
    parse_compose_yaml,
)

EXTENSION = "x-blinkvm"
"""Compose extension for BlinkVM settings: `template`, `timeout`, `size`, `cpu_count`, `memory_mb`, `envs`,
`metadata` and `allow_internet_access`."""


@dataclass(frozen=True)
class SandboxSpec:
    """What one sample's sandbox starts from, resolved from the task's sandbox config."""

    template: str | None = None
    """A template that already exists (`x-blinkvm.template`); None to build one or use the default image."""
    dockerfile: str | None = None
    """A Dockerfile to build the template from."""
    context: str | None = None
    """The Dockerfile's build context folder."""
    image: str | None = None
    """A base image to build the template from."""
    user: str | None = None
    """The user commands run as when they name none (compose `user`)."""
    workdir: str | None = None
    """The folder commands run in when they name none (compose `working_dir`)."""
    envs: dict[str, str] = field(default_factory=dict)
    timeout: float | None = None
    """Seconds the sandbox lives."""
    size: str | None = None
    cpu_count: int | None = None
    memory_mb: int | None = None
    metadata: dict[str, str] = field(default_factory=dict)
    allow_internet_access: bool | None = None
    ports: list[int] = field(default_factory=list)
    """Service ports to report as preview hosts in `connection()`."""


def _environment(environment: list[str] | dict[str, str | None] | None) -> dict[str, str]:
    if not environment:
        return {}
    if isinstance(environment, list):
        return dict(item.split("=", 1) for item in environment if "=" in item)
    return {k: v for k, v in environment.items() if v is not None}


def memory_mb(value: str) -> int:
    """A compose memory size ("512m", "2g", "1.5gb") in MiB."""
    m = re.match(r"^(\d+(?:\.\d+)?)\s*([kmgt]?)b?$", value.lower().strip())
    if not m or float(m.group(1)) <= 0:
        raise ValueError(f"invalid memory size {value!r}: expected e.g. '512m' or '2g'")
    scale = {"": 1 / (1024 * 1024), "k": 1 / 1024, "m": 1, "g": 1024, "t": 1024 * 1024}[m.group(2)]
    return max(1, int(float(m.group(1)) * scale))


def _resources(service: ComposeService) -> tuple[int | None, int | None]:
    cpu: int | None = None
    mem: int | None = None
    resources = service.deploy.resources if service.deploy else None
    if resources is not None:
        for spec in (resources.limits, resources.reservations):
            if spec is None:
                continue
            if cpu is None and spec.cpus:
                cpu = max(1, math.ceil(float(spec.cpus)))
            if mem is None and spec.memory:
                mem = memory_mb(spec.memory)
    if cpu is None and service.cpus:
        cpu = max(1, math.ceil(service.cpus))
    if mem is None and service.mem_limit:
        mem = memory_mb(service.mem_limit)
    return cpu, mem


def _ports(service: ComposeService) -> list[int]:
    ports: list[int] = []
    for entry in service.ports or []:
        container = str(entry).split(":")[-1]
        if container.endswith("/udp") or "-" in container:
            continue
        try:
            port = int(container.removesuffix("/tcp"))
        except ValueError:
            continue
        if port not in ports:
            ports.append(port)
    return ports


def default_service(config: ComposeConfig) -> tuple[str, ComposeService]:
    """The compose service samples run in: `x-default: true`, else `default` or `main`, else the first."""
    for name, service in config.services.items():
        if service.x_default:
            return name, service
    for name in ("default", "main"):
        if name in config.services:
            return name, config.services[name]
    name = next(iter(config.services))
    return name, config.services[name]


def _build_paths(build: str | ComposeBuild, compose_dir: Path) -> tuple[Path, Path]:
    if isinstance(build, str):
        context = compose_dir / build
        return context / "Dockerfile", context
    context = compose_dir / (build.context or ".")
    return context / (build.dockerfile or "Dockerfile"), context


def from_compose(config: ComposeConfig, compose_path: str | None) -> SandboxSpec:
    """Settings for a single-service compose config."""
    if len(config.services) > 1:
        raise ValueError(
            f"BlinkVM runs one service per sample, and this compose config has {len(config.services)} "
            f"({', '.join(config.services)}). Use a single service, or run the extra processes in it."
        )
    _, service = default_service(config)
    ext: dict[str, Any] = dict((config.extensions or {}).get(EXTENSION) or {})
    compose_dir = Path(compose_path).parent if compose_path else Path.cwd()

    template = ext.get("template")
    dockerfile = context = image = None
    if template:
        template = str(template)
    elif service.build is not None:
        dockerfile_path, context_path = _build_paths(service.build, compose_dir)
        if not dockerfile_path.is_file():
            raise FileNotFoundError(f"Dockerfile not found: {dockerfile_path}")
        dockerfile, context = str(dockerfile_path), str(context_path)
    elif service.image:
        image = service.image
    else:
        raise ValueError(f"the compose service needs 'image', 'build' or {EXTENSION}.template")

    cpu, mem = _resources(service)
    envs = _environment(service.environment)
    envs.update({str(k): str(v) for k, v in (ext.get("envs") or {}).items()})
    timeout = ext.get("timeout")
    return SandboxSpec(
        template=template,
        dockerfile=dockerfile,
        context=context,
        image=image,
        user=service.user,
        workdir=service.working_dir,
        envs=envs,
        timeout=float(timeout) if timeout is not None else None,
        size=ext.get("size"),
        cpu_count=int(ext["cpu_count"]) if ext.get("cpu_count") is not None else cpu,
        memory_mb=int(ext["memory_mb"]) if ext.get("memory_mb") is not None else mem,
        metadata={str(k): str(v) for k, v in (ext.get("metadata") or {}).items()},
        allow_internet_access=ext.get("allow_internet_access"),
        ports=_ports(service),
    )


def resolve(config: SandboxEnvironmentConfigType | None) -> SandboxSpec:
    """Settings for any config Inspect passes: None, a Dockerfile path, a compose path or a `ComposeConfig`."""
    if config is None:
        return SandboxSpec()
    if isinstance(config, ComposeConfig):
        return from_compose(config, None)
    if isinstance(config, str) and is_dockerfile(config):
        return SandboxSpec(dockerfile=config, context=str(Path(config).parent))
    if isinstance(config, str) and is_compose_yaml(config):
        return from_compose(parse_compose_yaml(config, multiple_services=True), config)
    raise ValueError(
        f"Unrecognized sandbox config {config!r}: expected a Dockerfile, a compose file (*.yaml or *.yml), "
        "a ComposeConfig, or nothing."
    )
