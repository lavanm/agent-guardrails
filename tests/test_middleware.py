"""End-to-end behavior of the ASGI middleware and the engine behind it."""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx
import pytest

from gateway_guardrails import GuardrailMiddleware, InMemoryRateLimiter, Policy

from .conftest import AUDIENCE, ISSUER, TokenFactory


class EchoApp:
    """Stands in for an MCP/A2A server: records what it received."""

    def __init__(self) -> None:
        self.bodies: list[bytes] = []
        self.lifespan_seen = False

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            self.lifespan_seen = True
            return
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        self.bodies.append(body)
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}).encode()
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": payload})


def build(rules: list[dict[str, Any]], **extra: Any) -> tuple[GuardrailMiddleware, EchoApp]:
    app = EchoApp()
    policy = Policy.model_validate({"name": "payments", "protocol": "mcp", "rules": rules, **extra})
    return GuardrailMiddleware(app, policy, limiter=InMemoryRateLimiter()), app


def client(app: Any, ip: str = "10.0.0.5") -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(ip, 1234)), base_url="http://test")


def rpc(method: str, request_id: int = 1, **params: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}


def call_tool(name: str, request_id: int = 1) -> dict[str, Any]:
    return rpc("tools/call", request_id, name=name, arguments={})


@pytest.fixture
def jwt_rule(public_pem: str) -> dict[str, Any]:
    return {"id": "auth", "jwt": {"public_keys": [public_pem], "issuers": [ISSUER], "audiences": [AUDIENCE]}}


@pytest.mark.anyio
async def test_allowed_request_reaches_app_with_identical_body(jwt_rule: dict, make_token: TokenFactory) -> None:
    mw, app = build([jwt_rule])
    raw = json.dumps(call_tool("get_balance")).encode()
    async with client(mw) as c:
        r = await c.post("/mcp", content=raw, headers={"authorization": f"Bearer {make_token()}"})
    assert r.status_code == 200
    assert app.bodies == [raw]


@pytest.mark.anyio
async def test_denied_request_never_reaches_app(jwt_rule: dict) -> None:
    mw, app = build([jwt_rule])
    async with client(mw) as c:
        r = await c.post("/mcp", json=call_tool("get_balance", request_id=42))
    assert r.status_code == 401
    assert r.headers["www-authenticate"].startswith('Bearer error="invalid_token"')
    assert r.headers["cache-control"] == "no-store"
    body = r.json()
    assert body["id"] == 42
    assert body["error"]["code"] == -32001
    assert body["error"]["data"] == {"guardrail": "auth"}
    assert app.bodies == []


@pytest.mark.anyio
async def test_get_requests_are_still_authenticated(jwt_rule: dict) -> None:
    # MCP Streamable HTTP uses GET for the server-to-client event stream.
    mw, _app = build([jwt_rule])
    async with client(mw) as c:
        r = await c.get("/mcp")
    assert r.status_code == 401
    assert r.json()["id"] is None


@pytest.mark.anyio
async def test_public_paths_bypass_policy(jwt_rule: dict) -> None:
    mw, _app = build([jwt_rule])
    async with client(mw) as c:
        r = await c.get("/.well-known/agent-card.json")
        r2 = await c.get("/.well-known/agent-card.json/")  # not an exact match: enforced
    assert r.status_code == 200
    assert r2.status_code == 401


@pytest.mark.anyio
async def test_tool_scoped_rate_limit(jwt_rule: dict, make_token: TokenFactory) -> None:
    mw, _app = build(
        [
            jwt_rule,
            {
                "id": "transfer-limit",
                "match": {"tools": ["transfer_funds"]},
                "rate_limit": {"requests": 2, "per_seconds": 60, "key": "principal"},
            },
        ]
    )
    alice = {"authorization": f"Bearer {make_token(sub='alice')}"}
    bob = {"authorization": f"Bearer {make_token(sub='bob')}"}
    async with client(mw) as c:
        statuses = [
            (await c.post("/mcp", json=call_tool("transfer_funds"), headers=alice)).status_code for _ in range(3)
        ]
        other_tool = await c.post("/mcp", json=call_tool("get_balance"), headers=alice)
        other_user = await c.post("/mcp", json=call_tool("transfer_funds"), headers=bob)
        limited = await c.post("/mcp", json=call_tool("transfer_funds"), headers=alice)
    assert statuses == [200, 200, 429]
    assert other_tool.status_code == 200
    assert other_user.status_code == 200
    assert int(limited.headers["retry-after"]) >= 1
    assert limited.json()["error"]["data"] == {"guardrail": "transfer-limit"}


@pytest.mark.anyio
async def test_unauthenticated_traffic_does_not_consume_budget(jwt_rule: dict, make_token: TokenFactory) -> None:
    # The rate limit is listed first, but authentication always runs before it.
    mw, _ = build([{"id": "rl", "rate_limit": {"requests": 1, "per_seconds": 60}}, jwt_rule])
    async with client(mw) as c:
        for _ in range(5):
            assert (await c.post("/mcp", json=call_tool("x"))).status_code == 401
        ok = await c.post("/mcp", json=call_tool("x"), headers={"authorization": f"Bearer {make_token()}"})
    assert ok.status_code == 200


@pytest.mark.anyio
async def test_batch_is_denied_as_a_unit() -> None:
    mw, app = build(
        [{"id": "rl", "match": {"tools": ["transfer_funds"]}, "rate_limit": {"requests": 1, "per_seconds": 60}}]
    )
    batch = [call_tool("get_balance", 1), call_tool("transfer_funds", 2), call_tool("transfer_funds", 3)]
    async with client(mw) as c:
        r = await c.post("/mcp", json=batch)
    assert r.status_code == 429
    assert r.json()["id"] is None
    assert app.bodies == []


@pytest.mark.anyio
async def test_method_scoped_rule_ignores_other_methods() -> None:
    mw, _ = build([{"id": "send", "match": {"methods": ["message/send"]}, "require_headers": {"x-tenant": ["acme"]}}])
    async with client(mw) as c:
        assert (await c.post("/a2a", json=rpc("tasks/get"))).status_code == 200
        assert (await c.post("/a2a", json=rpc("message/send"))).status_code == 403
        ok = await c.post("/a2a", json=rpc("message/send"), headers={"x-tenant": "acme"})
        wrong = await c.post("/a2a", json=rpc("message/send"), headers={"x-tenant": "evil"})
    assert ok.status_code == 200
    assert wrong.status_code == 403


@pytest.mark.anyio
async def test_ip_filter_with_peer_address() -> None:
    mw, _ = build([{"id": "ips", "ip_filter": {"allow": ["10.0.0.0/8"], "deny": ["10.9.0.0/16"]}}])
    async with client(mw, ip="10.0.0.5") as c:
        assert (await c.post("/mcp", json=rpc("ping"))).status_code == 200
    async with client(mw, ip="10.9.1.1") as c:
        assert (await c.post("/mcp", json=rpc("ping"))).status_code == 403
    async with client(mw, ip="192.168.1.1") as c:
        r = await c.post("/mcp", json=rpc("ping"), headers={"x-forwarded-for": "10.0.0.1"})
    assert r.status_code == 403  # forwarded headers are ignored with source: peer


@pytest.mark.anyio
async def test_ip_filter_with_trusted_forwarded_for() -> None:
    mw, _ = build(
        [{"id": "ips", "ip_filter": {"allow": ["203.0.113.0/24"]}}],
        client_ip={"source": "x-forwarded-for", "trusted_hops": 1},
    )
    async with client(mw, ip="10.0.0.2") as c:
        # A client-supplied first entry cannot bypass the filter: the proxy-added last entry wins.
        spoofed = await c.post("/mcp", json=rpc("ping"), headers={"x-forwarded-for": "203.0.113.9, 198.51.100.7"})
        genuine = await c.post("/mcp", json=rpc("ping"), headers={"x-forwarded-for": "198.51.100.7, 203.0.113.9"})
        missing = await c.post("/mcp", json=rpc("ping"))
    assert spoofed.status_code == 403
    assert genuine.status_code == 200
    assert missing.status_code == 403


@pytest.mark.anyio
async def test_body_size_limit() -> None:
    mw, app = build([{"id": "ips", "ip_filter": {"allow": ["0.0.0.0/0"]}}], max_body_bytes=1024)
    async with client(mw) as c:
        r = await c.post("/mcp", json=rpc("tools/call", name="x", arguments={"blob": "a" * 2048}))
    assert r.status_code == 413
    assert app.bodies == []


@pytest.mark.anyio
async def test_duplicate_json_keys_are_rejected() -> None:
    mw, app = build(
        [{"id": "rl", "match": {"tools": ["transfer_funds"]}, "rate_limit": {"requests": 1, "per_seconds": 60}}]
    )
    smuggled = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_balance","name":"transfer_funds"}}'
    async with client(mw) as c:
        r = await c.post("/mcp", content=smuggled, headers={"content-type": "application/json"})
    assert r.status_code == 400
    assert app.bodies == []


@pytest.mark.anyio
async def test_non_json_body_only_hits_catch_all_rules() -> None:
    mw, _app = build(
        [
            {"id": "tool", "match": {"tools": ["x"]}, "require_headers": {"x-never": []}},
            {"id": "all", "require_headers": {"x-tenant": []}},
        ]
    )
    async with client(mw) as c:
        assert (await c.post("/mcp", content=b"not json")).status_code == 403
        assert (await c.post("/mcp", content=b"not json", headers={"x-tenant": "a"})).status_code == 200


@pytest.mark.anyio
async def test_audit_event_is_structured_and_has_no_token(
    jwt_rule: dict, make_token: TokenFactory, caplog: pytest.LogCaptureFixture
) -> None:
    mw, _ = build([jwt_rule])
    token = make_token(sub="alice")
    with caplog.at_level(logging.INFO, logger="gateway_guardrails.audit"):
        async with client(mw) as c:
            await c.post("/mcp", json=call_tool("get_balance"), headers={"authorization": f"Bearer {token}"})
    event = json.loads(caplog.records[-1].message)
    assert event["allowed"] is True
    assert event["subject"] == "alice"
    assert event["tools"] == ["get_balance"]
    assert token not in caplog.text


@pytest.mark.anyio
async def test_websocket_is_refused_and_lifespan_passes_through() -> None:
    mw, app = build([{"id": "ips", "ip_filter": {"allow": ["0.0.0.0/0"]}}])
    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    async def receive() -> dict[str, Any]:
        return {"type": "websocket.connect"}

    await mw({"type": "websocket", "path": "/mcp", "headers": []}, receive, send)
    assert sent == [{"type": "websocket.close", "code": 1008}]
    await mw({"type": "lifespan"}, receive, send)
    assert app.lifespan_seen


def test_policy_can_be_loaded_from_path(tmp_path: Any) -> None:
    path = tmp_path / "p.yaml"
    path.write_text("name: x\nprotocol: a2a\nrules:\n- id: ips\n  ip_filter: {allow: [10.0.0.0/8]}\n")
    assert GuardrailMiddleware(EchoApp(), path).policy.protocol == "a2a"
