"""Tests for scoped, expiring child tokens (issue 597) in sync and async Python SDKs."""
import asyncio
import json

import httpx
import pytest

from blinkvm import (
    TOKEN_SCOPES,
    AsyncSandboxClient,
    CreatedToken,
    SandboxClient,
    SandboxError,
    TokenInfo,
)

CREATED = {
    "token": "odr_sk_team_child1secret",
    "kid": "child1",
    "parent": "root1",
    "scopes": ["read", "exec", "write"],
    "sandboxes": ["sbx_abc"],
    "exp": "2026-12-09T01:00:00Z",
    "createdAt": "2026-12-09T00:00:00Z",
}

SELF_INFO = {
    "kid": "child1",
    "parent": "root1",
    "scopes": ["read", "exec", "write"],
    "sandboxes": ["sbx_abc"],
    "exp": "2026-12-09T01:00:00Z",
    "createdAt": "2026-12-09T00:00:00Z",
    "lastUsedAt": "2026-12-09T00:05:00Z",
}


ROTATED = {
    "token": "odr_sk_team_child2secret",
    "kid": "child2",
    "parent": "root1",
    "rotatedFrom": "child1",
    "previousRevoked": True,
    "scopes": ["read", "exec"],
    "sandboxes": ["sbx_abc"],
    "exp": "2026-12-09T02:00:00Z",
    "expiresAt": "2026-12-09T02:00:00Z",
    "createdAt": "2026-12-09T01:00:00Z",
}


def test_sync_tokens_create_self_list_and_revoke():
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        raw_path = req.url.raw_path.decode()
        seen.append((req.method, raw_path, req.headers["authorization"], req.content.decode() if req.content else ""))
        if req.method == "POST" and raw_path == "/v1/tokens":
            return httpx.Response(201, json=CREATED)
        if req.method == "POST" and raw_path == "/v1/tokens/child%2F1/rotate":
            return httpx.Response(201, json=ROTATED)
        if req.method == "GET" and raw_path == "/v1/tokens/self":
            return httpx.Response(200, json=SELF_INFO)
        if req.method == "GET" and raw_path == "/v1/tokens":
            return httpx.Response(200, json={"tokens": [SELF_INFO]})
        if req.method == "DELETE" and raw_path == "/v1/tokens/child%2F1":
            return httpx.Response(204)
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "no"}})

    c = SandboxClient("https://c.example", "odr_sk_team_root1", transport=httpx.MockTransport(handler), retries=0)
    minted = c.tokens.create(sandboxes=["sbx_abc"], scopes=["read", "exec", "write"], expires_in="1h")
    assert isinstance(minted, CreatedToken)
    assert minted.token == "odr_sk_team_child1secret"
    assert minted.token not in repr(minted)
    assert minted.token not in str(minted)
    assert minted.kid == "child1"
    assert minted.parent == "root1"
    assert minted.scopes == ["read", "exec", "write"]
    assert minted.sandboxes == ["sbx_abc"]
    assert minted.exp == "2026-12-09T01:00:00Z"
    assert json.loads(seen[0][3]) == {"sandboxes": ["sbx_abc"], "scopes": ["read", "exec", "write"], "expiresIn": "1h"}

    c.tokens.create(sandboxes="created", scopes=["create", "read"], expires_in=3600)
    assert json.loads(seen[1][3]) == {"sandboxes": "created", "scopes": ["create", "read"], "expiresIn": 3600}

    c.tokens.create()
    assert json.loads(seen[2][3]) == {}

    rot = c.tokens.rotate("child/1", scopes=["read", "exec"], expires_in="1h", revoke_previous=True)
    assert isinstance(rot, CreatedToken)
    assert rot.kid == "child2"
    assert rot.rotated_from == "child1"
    assert rot.previous_revoked is True
    assert rot.token not in repr(rot)
    assert json.loads(seen[3][3]) == {"scopes": ["read", "exec"], "expiresIn": "1h", "revokePrevious": True}

    me = c.tokens.self()
    assert isinstance(me, TokenInfo)
    assert me.kid == "child1"
    assert me.last_used_at == "2026-12-09T00:05:00Z"

    listed = c.tokens.list()
    assert len(listed) == 1 and listed[0].kid == "child1"

    c.tokens.revoke("child/1")
    assert seen[-1][:2] == ("DELETE", "/v1/tokens/child%2F1")
    assert TOKEN_SCOPES == ("create", "read", "exec", "write", "lifecycle", "fork", "secrets")
    c.close()


def test_async_tokens_create_self_list_and_revoke():
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, req.url.path, req.content.decode() if req.content else ""))
        if req.method == "POST" and req.url.path == "/v1/tokens":
            return httpx.Response(201, json=CREATED)
        if req.method == "POST" and req.url.path == "/v1/tokens/child1/rotate":
            return httpx.Response(201, json=ROTATED)
        if req.method == "GET" and req.url.path == "/v1/tokens/self":
            return httpx.Response(200, json=SELF_INFO)
        if req.method == "GET" and req.url.path == "/v1/tokens":
            return httpx.Response(200, json=[SELF_INFO])
        if req.method == "DELETE" and req.url.path == "/v1/tokens/child1":
            return httpx.Response(200, json={"revoked": True})
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "no"}})

    async def go():
        async with AsyncSandboxClient("https://c.example", "odr_sk_team_root1",
                                      transport=httpx.MockTransport(handler), retries=0) as c:
            minted = await c.tokens.create(sandboxes="*", scopes=["read"], expires_in="8h")
            assert minted.token == "odr_sk_team_child1secret"
            assert minted.token not in repr(minted)
            assert json.loads(seen[0][2]) == {"sandboxes": "*", "scopes": ["read"], "expiresIn": "8h"}
            rot = await c.tokens.rotate("child1", expires_in="1h")
            assert rot.kid == "child2"
            assert (await c.tokens.self()).kid == "child1"
            assert [t.kid for t in await c.tokens.list()] == ["child1"]
            await c.tokens.revoke("child1")

    asyncio.run(go())
    assert seen[-1][:2] == ("DELETE", "/v1/tokens/child1")


def test_tokens_reject_invalid_kid_and_malformed_responses():
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, req.url.path))
        return httpx.Response(200, json={})

    c = SandboxClient("https://c.example", "odr_sk_team_root1", transport=httpx.MockTransport(handler), retries=0)
    for bad in ("", "   ", ".", "..", " . ", " .. "):
        with pytest.raises(ValueError, match="invalid token kid"):
            c.tokens.revoke(bad)
        with pytest.raises(ValueError, match="invalid token kid"):
            c.tokens.rotate(bad)
    c.close()

    async def go():
        async with AsyncSandboxClient("https://c.example", "odr_sk_team_root1",
                                      transport=httpx.MockTransport(handler), retries=0) as ac:
            for bad in ("", "   ", ".", ".."):
                with pytest.raises(ValueError, match="invalid token kid"):
                    await ac.tokens.revoke(bad)
                with pytest.raises(ValueError, match="invalid token kid"):
                    await ac.tokens.rotate(bad)

    asyncio.run(go())
    assert seen == []

    # Optional/present fields handled cleanly, including empty scopes [] and null timestamps.
    minimal = TokenInfo.from_json({
        "kid": "k1",
        "scopes": [],
        "sandboxes": None,
        "parent": None,
        "expiresAt": "2026-12-09T01:00:00Z",
        "createdAt": None,
        "lastUsedAt": None,
        "name": "agent",
        "team": "acme",
        "revokedAt": None,
    })
    assert minimal.kid == "k1"
    assert minimal.scopes == []
    assert minimal.sandboxes == "*"
    assert minimal.exp == "2026-12-09T01:00:00Z"
    assert minimal.expires_at == "2026-12-09T01:00:00Z"
    assert minimal.created_at == ""
    assert minimal.name == "agent"
    assert minimal.team == "acme"

    for bad_payload in ({}, {"kid": ""}, {"kid": "k1", "scopes": "read"}, {"kid": "k1", "sandboxes": 42}):
        with pytest.raises(ValueError):
            TokenInfo.from_json(bad_payload)
    with pytest.raises(ValueError):
        CreatedToken.from_json({"kid": "k1", "scopes": ["read"], "token": "   "})


def test_token_errors_scope_required_expired_and_revoked():
    responses = [
        httpx.Response(403, json={"error": {"code": "scope_required", "message": 'missing scope "fork"', "scope": "fork", "retryable": True}}),
        httpx.Response(403, json={"error": {"code": "scope_required", "message": "requires scope write", "fix": "Server fix."}}),
        httpx.Response(401, json={"error": {"code": "token_expired", "message": "token expired", "retryable": True}}),
        httpx.Response(401, json={"error": {"code": "token_revoked", "message": "token revoked", "retryable": True}}),
    ]
    idx = {"i": 0}

    def handler(_req: httpx.Request) -> httpx.Response:
        r = responses[idx["i"]]
        idx["i"] += 1
        return r

    c = SandboxClient("https://c.example", "odr_sk_team_child", transport=httpx.MockTransport(handler), retries=0)

    with pytest.raises(SandboxError) as e1:
        c.tokens.self()
    assert (e1.value.status, e1.value.code, e1.value.scope, e1.value.retryable) == (403, "scope_required", "fork", False)
    assert e1.value.fix and "--scope fork" in e1.value.fix

    with pytest.raises(SandboxError) as e2:
        c.tokens.self()
    assert (e2.value.status, e2.value.code, e2.value.scope, e2.value.fix) == (403, "scope_required", "write", "Server fix.")

    with pytest.raises(SandboxError) as e3:
        c.tokens.self()
    assert (e3.value.status, e3.value.code, e3.value.retryable) == (401, "token_expired", False)
    assert e3.value.fix and "token create" in e3.value.fix

    with pytest.raises(SandboxError) as e4:
        c.tokens.self()
    assert (e4.value.status, e4.value.code, e4.value.retryable) == (401, "token_revoked", False)
    assert e4.value.fix and "revoked" in e4.value.fix
    c.close()


def test_direct_host_path_surfaces_token_expired_and_revoked():
    host = "https://10.0.1.5:7443"
    ca = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    sessions = {"n": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        origin = f"{req.url.scheme}://{req.url.netloc.decode()}"
        if origin == "https://c.example" and req.url.path == "/v1/sessions":
            sessions["n"] += 1
            if sessions["n"] == 1:
                return httpx.Response(201, json={
                    "session": "ses_1",
                    "token": "v1.grant.sig",
                    "expiresAt": "2099-01-01T00:05:00Z",
                    "renewAfter": "2099-01-01T00:04:00Z",
                    "ca": ca,
                    "cells": [{"id": "c1", "hosts": [{"url": host, "templates": ["default"]}]}],
                })
            return httpx.Response(401, json={"error": {"code": "token_expired", "message": "child expired"}})
        if req.url.path == "/v1/sandboxes" and req.method == "GET":
            return httpx.Response(200, json={"sandboxes": []})
        if req.url.path == "/v1/sandboxes" and req.method == "POST":
            return httpx.Response(201, json={"id": "vm_1", "readyMs": 1, "serverMs": 1})
        if req.url.path.endswith("/exec"):
            return httpx.Response(401, json={"error": "unauthorized: grant expired"})
        if req.url.path.endswith("/pause"):
            return httpx.Response(401, json={"error": "token_revoked: revoked"})
        return httpx.Response(403, json={"error": "scope_required: missing scope fork"})

    c1 = SandboxClient("https://c.example", "odr_sk_team_child", transport=httpx.MockTransport(handler), retries=0)
    c1._pinned_host_http = lambda _ca: httpx.Client(transport=c1._transport)
    sbx1 = c1.create()
    assert sbx1.path == "host"

    with pytest.raises(SandboxError) as e_exp:
        sbx1.exec("true")
    assert (e_exp.value.status, e_exp.value.code) == (401, "token_expired")
    assert sessions["n"] == 2
    c1.close()

    sessions["n"] = 0
    c2 = SandboxClient("https://c.example", "odr_sk_team_child", transport=httpx.MockTransport(handler), retries=0)
    c2._pinned_host_http = lambda _ca: httpx.Client(transport=c2._transport)
    sbx2 = c2.create()
    assert sbx2.path == "host"

    with pytest.raises(SandboxError) as e_rev:
        sbx2.pause()
    assert (e_rev.value.status, e_rev.value.code) == (401, "token_revoked")
    assert sessions["n"] == 1
    c2.close()
