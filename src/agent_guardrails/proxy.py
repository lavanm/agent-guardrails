"""Streaming reverse proxy for running the guardrail as a sidecar.

Use this when the MCP or A2A server is not a Python ASGI app (or you do not want to
change its code). Responses are streamed, so MCP Streamable HTTP and A2A
``message/stream`` server-sent events pass through without buffering.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

import httpx

from .middleware import ASGIApp, GuardrailMiddleware, Receive, Scope, Send
from .policy import Policy
from .ratelimit import RateLimiter

# RFC 9110 section 7.6.1 connection-specific headers, plus ones the proxy rewrites.
_HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}


class ReverseProxy:
    def __init__(
        self,
        upstream: str,
        *,
        timeout: float = 300.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.upstream = upstream.rstrip("/")
        self._client = client or httpx.AsyncClient(
            timeout=httpx.Timeout(timeout, connect=10.0),
            follow_redirects=False,
            limits=httpx.Limits(max_connections=200, max_keepalive_connections=50),
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self._lifespan(receive, send)
            return
        if scope["type"] != "http":
            return
        path = scope.get("path", "")
        if path in ("/healthz", "/readyz"):
            await _respond(send, 200, {"status": "ok"})
            return

        raw_path = scope.get("raw_path") or path.encode()
        query = scope.get("query_string", b"")
        url = self.upstream + raw_path.decode("latin-1") + (("?" + query.decode("latin-1")) if query else "")

        headers = [
            (k.decode("latin-1"), v.decode("latin-1"))
            for k, v in scope.get("headers", [])
            if k.decode("latin-1").lower() not in _HOP_BY_HOP
        ]
        client = scope.get("client")
        if client:
            existing = next((v for k, v in headers if k.lower() == "x-forwarded-for"), None)
            headers = [(k, v) for k, v in headers if k.lower() != "x-forwarded-for"]
            headers.append(("x-forwarded-for", f"{existing}, {client[0]}" if existing else client[0]))
        headers.append(("x-forwarded-proto", scope.get("scheme", "http")))

        request = self._client.build_request(
            scope.get("method", "GET"), url, headers=headers, content=_request_body(receive)
        )
        try:
            response = await self._client.send(request, stream=True)
        except httpx.TimeoutException:
            await _respond(send, 504, {"error": "upstream timed out"})
            return
        except httpx.HTTPError:
            await _respond(send, 502, {"error": "upstream unavailable"})
            return
        try:
            await send(
                {
                    "type": "http.response.start",
                    "status": response.status_code,
                    "headers": [
                        (k.encode("latin-1"), v.encode("latin-1"))
                        for k, v in response.headers.multi_items()
                        if k.lower() not in _HOP_BY_HOP - {"content-length"}
                    ],
                }
            )
            async for chunk in response.aiter_raw():
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
            await send({"type": "http.response.body", "body": b""})
        finally:
            await response.aclose()

    async def _lifespan(self, receive: Receive, send: Send) -> None:
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                await self._client.aclose()
                await send({"type": "lifespan.shutdown.complete"})
                return


async def _request_body(receive: Receive) -> AsyncIterator[bytes]:
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return
        body = message.get("body", b"")
        if body:
            yield body
        if not message.get("more_body", False):
            return


async def _respond(send: Send, status: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": body})


def create_proxy_app(
    policy: Policy,
    upstream: str,
    *,
    limiter: RateLimiter | None = None,
    timeout: float = 300.0,
) -> ASGIApp:
    """The guardrail sidecar: policy enforcement in front of a streaming reverse proxy."""
    return GuardrailMiddleware(ReverseProxy(upstream, timeout=timeout), policy, limiter=limiter)
