from __future__ import annotations

from typing import Any

import httpx
import pytest

from gateway_guardrails import GuardrailMiddleware, Policy
from gateway_guardrails.proxy import ReverseProxy, create_proxy_app


class Upstream:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        headers = {k.decode(): v.decode() for k, v in scope["headers"]}
        self.requests.append({"path": scope["path"], "query": scope["query_string"], "headers": headers, "body": body})
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"text/event-stream"), (b"x-upstream", b"1")],
            }
        )
        for i in range(3):
            await send({"type": "http.response.body", "body": f"data: {i}\n\n".encode(), "more_body": True})
        await send({"type": "http.response.body", "body": b""})


def proxy_for(upstream: Any) -> ReverseProxy:
    return ReverseProxy("http://upstream", client=httpx.AsyncClient(transport=httpx.ASGITransport(app=upstream)))


@pytest.mark.anyio
async def test_proxy_streams_and_forwards() -> None:
    upstream = Upstream()
    proxy = proxy_for(upstream)
    transport = httpx.ASGITransport(app=proxy, client=("198.51.100.7", 5000))
    async with httpx.AsyncClient(transport=transport, base_url="http://edge") as c:
        r = await c.post(
            "/mcp?x=1", content=b'{"jsonrpc":"2.0"}', headers={"x-forwarded-for": "203.0.113.1", "connection": "close"}
        )
    assert r.status_code == 200
    assert r.text == "data: 0\n\ndata: 1\n\ndata: 2\n\n"
    assert r.headers["x-upstream"] == "1"
    seen = upstream.requests[0]
    assert seen["path"] == "/mcp"
    assert seen["query"] == b"x=1"
    assert seen["body"] == b'{"jsonrpc":"2.0"}'
    assert seen["headers"]["x-forwarded-for"] == "203.0.113.1, 198.51.100.7"
    assert "connection" not in seen["headers"] or seen["headers"]["connection"] != "close"


@pytest.mark.anyio
async def test_proxy_health_and_upstream_failures() -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    def slow(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    for handler, status in ((fail, 502), (slow, 504)):
        proxy = ReverseProxy("http://upstream", client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=proxy), base_url="http://edge") as c:
            assert (await c.get("/healthz")).json() == {"status": "ok"}
            assert (await c.post("/mcp", content=b"{}")).status_code == status


@pytest.mark.anyio
async def test_proxy_lifespan_closes_client() -> None:
    client = httpx.AsyncClient()
    proxy = ReverseProxy("http://upstream", client=client)
    messages = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return next(messages)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    await proxy({"type": "lifespan"}, receive, send)
    assert [m["type"] for m in sent] == ["lifespan.startup.complete", "lifespan.shutdown.complete"]
    assert client.is_closed


def test_create_proxy_app_wraps_with_policy() -> None:
    policy = Policy.model_validate(
        {"name": "p", "protocol": "mcp", "rules": [{"id": "ips", "ip_filter": {"allow": ["10.0.0.0/8"]}}]}
    )
    app = create_proxy_app(policy, "http://upstream:9000/")
    assert isinstance(app, GuardrailMiddleware)
    assert isinstance(app.app, ReverseProxy)
    assert app.app.upstream == "http://upstream:9000"
