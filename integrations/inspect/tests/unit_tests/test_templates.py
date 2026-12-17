from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import httpx
import pytest

from inspect_blinkvm import _templates


@pytest.fixture(autouse=True)
def _api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BLINK_SANDBOX_API_KEY", "odr_test")
    monkeypatch.delenv("BLINK_SANDBOX_URL", raising=False)
    monkeypatch.setattr(_templates, "POLL_INTERVAL", 0)
    _templates._locks.clear()


def test_final_user_follows_stages() -> None:
    assert _templates.final_user("FROM python:3.12\n") is None
    assert _templates.final_user("FROM python:3.12\nUSER agent\n") == "agent"
    assert _templates.final_user("FROM python:3.12\nUSER agent\nUSER root\n") is None
    multi = "FROM python:3.12 AS base\nUSER agent\nFROM base\nRUN true\n"
    assert _templates.final_user(multi) == "agent"
    assert _templates.final_user("FROM a AS build\nUSER x\nFROM alpine\n") is None


def test_a_non_root_final_user_moves_to_the_commands() -> None:
    text, user = _templates.prepare_dockerfile("FROM python:3.12\nUSER agent")
    assert text.endswith("USER agent\nUSER root\n")
    assert user == "agent"
    text, user = _templates.prepare_dockerfile("FROM python:3.12\n")
    assert text == "FROM python:3.12\n"
    assert user is None


def _context(tmp_path: Path) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text("print('hi')\n")
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets" / "key.pem").write_text("x")
    (tmp_path / "debug.log").write_text("x")
    (tmp_path / "keep.log").write_text("x")
    (tmp_path / ".dockerignore").write_text("# comment\nsecrets\n*.log\n!keep.log\n")
    return tmp_path


def test_dockerignore_keeps_and_drops_files(tmp_path: Path) -> None:
    files = [rel for rel, _ in _templates.context_files(_context(tmp_path))]
    assert files == [".dockerignore", "app/main.py", "keep.log"]


def test_template_names_follow_every_input(tmp_path: Path) -> None:
    ctx = _context(tmp_path)
    files = _templates.context_files(ctx)
    name = _templates.dockerfile_template_name("FROM alpine\n", files)
    assert name.startswith("inspect-") and len(name) == len("inspect-") + 16
    assert name == _templates.dockerfile_template_name("FROM alpine\n", files)
    assert name != _templates.dockerfile_template_name("FROM alpine:3\n", files)
    (ctx / "app" / "main.py").write_text("print('changed')\n")
    assert name != _templates.dockerfile_template_name("FROM alpine\n", _templates.context_files(ctx))
    (ctx / "debug.log").write_text("ignored files don't count")
    changed = _templates.dockerfile_template_name("FROM alpine\n", _templates.context_files(ctx))
    assert changed == _templates.dockerfile_template_name("FROM alpine\n", _templates.context_files(ctx))
    assert _templates.image_template_name("alpine") != _templates.image_template_name("alpine:3")


def test_the_archive_holds_the_context_and_the_dockerfile(tmp_path: Path) -> None:
    ctx = _context(tmp_path)
    archive = _templates.context_archive("FROM alpine\nUSER root\n", _templates.context_files(ctx))
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        names = tar.getnames()
        dockerfile = tar.extractfile(_templates.DOCKERFILE_IN_CONTEXT).read()  # type: ignore[union-attr]
        owners = {(m.uid, m.gid) for m in tar.getmembers()}
    assert sorted(names) == sorted([".dockerignore", "app/main.py", "keep.log", _templates.DOCKERFILE_IN_CONTEXT])
    assert dockerfile == b"FROM alpine\nUSER root\n"
    assert owners == {(0, 0)}


class FakeAPI:
    """The template endpoints, in memory."""

    def __init__(self, status: str | None = None, final: str = "ready") -> None:
        self.status = status
        self.final = final
        self.requests: list[tuple[str, str, object]] = []
        self.polls = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content) if request.headers.get("content-type") == "application/json" else None
        self.requests.append((request.method, path, body))
        if request.url.host == "uploads.example":
            assert "authorization" not in request.headers
            return httpx.Response(200)
        assert request.headers["authorization"] == "Bearer odr_test"
        if request.method == "GET" and path.endswith("/logs"):
            return httpx.Response(200, json={"logs": ["step 1", "error: boom"]})
        if request.method == "GET":
            if self.status is None:
                return httpx.Response(404, json={"error": "not found"})
            self.polls += 1
            if self.status == "building" and self.polls > 1:
                self.status = self.final
            return httpx.Response(200, json={"status": self.status, "error": "RUN failed"})
        if path == "/v1/templates/uploads":
            return httpx.Response(200, json={"uploadId": "up-1", "url": "https://uploads.example/put"})
        if path == "/v1/templates":
            self.status = "building"
            return httpx.Response(202, json={"status": "building"})
        return httpx.Response(500)


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> FakeAPI:
    fake = FakeAPI()
    monkeypatch.setattr(_templates, "_transport", httpx.MockTransport(fake.handler))
    return fake


async def test_a_new_dockerfile_uploads_its_context_and_builds(tmp_path: Path, api: FakeAPI) -> None:
    (tmp_path / "Dockerfile").write_text("FROM python:3.12-slim\nCOPY app /app\nUSER agent\n")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "x").write_text("x")
    built = await _templates.template_for_dockerfile(tmp_path / "Dockerfile")
    assert built.user == "agent"
    posts = [(path, body) for method, path, body in api.requests if method == "POST"]
    assert posts[0] == ("/v1/templates/uploads", {})
    assert posts[1] == (
        "/v1/templates",
        {"name": built.name, "contextUploadId": "up-1", "dockerfilePath": _templates.DOCKERFILE_IN_CONTEXT},
    )
    assert any(method == "PUT" for method, _, _ in api.requests)


async def test_a_ready_template_is_reused(tmp_path: Path, api: FakeAPI) -> None:
    api.status = "ready"
    built = await _templates.template_for_image("python:3.12-slim")
    assert built.name == _templates.image_template_name("python:3.12-slim")
    assert [method for method, _, _ in api.requests] == ["GET"]


async def test_an_image_builds_from_a_one_line_dockerfile(api: FakeAPI) -> None:
    built = await _templates.template_for_image("python:3.12-slim")
    post = next(body for method, path, body in api.requests if method == "POST")
    assert post == {"name": built.name, "dockerfile": "FROM python:3.12-slim\n"}


async def test_a_failed_build_reports_the_error_and_log(api: FakeAPI) -> None:
    api.final = "failed"
    with pytest.raises(_templates.TemplateBuildError, match="RUN failed") as error:
        await _templates.template_for_image("python:3.12-slim")
    assert "error: boom" in str(error.value)


def test_the_key_is_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BLINK_SANDBOX_API_KEY")
    monkeypatch.delenv("BLINKVM_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="BLINK_SANDBOX_API_KEY"):
        _templates._connection()


def test_the_api_url_comes_with_its_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BLINK_SANDBOX_URL", "https://api.example.test/v1/")
    assert _templates._connection() == ("https://api.example.test", {"Authorization": "Bearer odr_test"})
