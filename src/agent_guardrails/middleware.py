"""ASGI middleware that enforces a guardrail policy in front of an MCP or A2A server.

It works with any ASGI app: FastMCP's Streamable HTTP app, the A2A Python SDK's
Starlette/FastAPI apps, or the bundled reverse proxy. The request body is buffered
(up to ``max_body_bytes``) so it can be inspected, then replayed unchanged.
"""

from __future__ import annotations

import ipaddress
import json
import time
from collections.abc import Awaitable, Callable, MutableMapping
from pathlib import Path
from typing import Any

from . import audit
from .engine import Decision, GuardrailEngine, IPAddress, RequestContext
from .jsonrpc import AmbiguousRequestError, error_body, parse_calls
from .policy import Policy
from .ratelimit import RateLimiter

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

_BODY_METHODS = {"POST", "PUT", "PATCH"}


class _BodyTooLargeError(Exception):
    pass


class GuardrailMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        policy: Policy | str | Path,
        *,
        limiter: RateLimiter | None = None,
        engine: GuardrailEngine | None = None,
    ) -> None:
        self.app = app
        self.policy = policy if isinstance(policy, Policy) else Policy.load(policy)
        self.engine = engine or GuardrailEngine(self.policy, limiter=limiter)
        self._public = set(self.policy.public_paths)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "websocket":
            # MCP and A2A do not use WebSockets; refuse rather than bypass the policy.
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http" or scope.get("path") in self._public:
            await self.app(scope, receive, send)
            return

        started = time.perf_counter()
        headers = _headers(scope)
        client_ip = self._client_ip(scope, headers)
        body = b""
        calls = None
        try:
            if scope.get("method", "GET").upper() in _BODY_METHODS:
                body = await self._read_body(receive, headers)
                calls = parse_calls(body)
        except _BodyTooLargeError:
            await self._deny(
                scope, send, None, Decision(False, 413, None, "request body too large"), started, headers, client_ip
            )
            return
        except AmbiguousRequestError as exc:
            await self._deny(scope, send, None, Decision(False, 400, None, str(exc)), started, headers, client_ip)
            return

        ctx = RequestContext(
            path=scope.get("path", ""),
            headers=headers,
            client_ip=client_ip,
            calls=calls or (),
        )
        decision = await self.engine.evaluate(ctx)
        audit.record(self.policy.name, self.policy.protocol, ctx, decision, started=started)
        if not decision.allowed:
            request_id = ctx.calls[0].id if len(ctx.calls) == 1 else None
            await _send_error(send, decision, request_id)
            return
        await self.app(scope, _replay(body, receive), send)

    async def _deny(
        self,
        scope: Scope,
        send: Send,
        request_id: Any,
        decision: Decision,
        started: float,
        headers: dict[str, str],
        client_ip: IPAddress | None,
    ) -> None:
        ctx = RequestContext(path=scope.get("path", ""), headers=headers, client_ip=client_ip)
        audit.record(self.policy.name, self.policy.protocol, ctx, decision, started=started)
        await _send_error(send, decision, request_id)

    async def _read_body(self, receive: Receive, headers: dict[str, str]) -> bytes:
        limit = self.policy.max_body_bytes
        declared = headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > limit:
            raise _BodyTooLargeError
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                break
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > limit:
                raise _BodyTooLargeError
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        return b"".join(chunks)

    def _client_ip(self, scope: Scope, headers: dict[str, str]) -> IPAddress | None:
        cfg = self.policy.client_ip
        if cfg.source == "x-forwarded-for":
            forwarded = [p.strip() for p in headers.get("x-forwarded-for", "").split(",") if p.strip()]
            # Each trusted proxy appends the address it received from; the entry
            # ``trusted_hops`` from the right is the first one a client cannot forge.
            if len(forwarded) >= cfg.trusted_hops:
                return _parse_ip(forwarded[-cfg.trusted_hops])
            return None
        client = scope.get("client")
        return _parse_ip(client[0]) if client else None


def _parse_ip(value: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _headers(scope: Scope) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw_name, raw_value in scope.get("headers", []):
        name = raw_name.decode("latin-1").lower()
        value = raw_value.decode("latin-1")
        result[name] = f"{result[name]}, {value}" if name in result else value
    return result


def _replay(body: bytes, receive: Receive) -> Receive:
    sent = False

    async def replay() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay


async def _send_error(send: Send, decision: Decision, request_id: Any) -> None:
    message = decision.reason or "request denied by guardrail policy"
    body = error_body(request_id, decision.status, message, decision.rule_id)
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode()),
        (b"cache-control", b"no-store"),
    ]
    if decision.status == 401:
        challenge = f'Bearer error="invalid_token", error_description={json.dumps(message)}'
        headers.append((b"www-authenticate", challenge.encode("latin-1", "replace")))
    if decision.status == 429 and decision.retry_after is not None:
        headers.append((b"retry-after", str(max(1, int(decision.retry_after + 0.999))).encode()))
    await send({"type": "http.response.start", "status": decision.status, "headers": headers})
    await send({"type": "http.response.body", "body": body})
