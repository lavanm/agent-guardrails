"""Real MCP server (official Python SDK) behind the guardrail, served by uvicorn."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

pytest.importorskip("mcp.server.mcpserver")
uvicorn = pytest.importorskip("uvicorn")

from mcp.server.mcpserver import MCPServer  # noqa: E402

from gateway_guardrails import GuardrailMiddleware, Policy  # noqa: E402

from .conftest import AUDIENCE, ISSUER, TokenFactory  # noqa: E402


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def mcp_url(public_pem: str) -> Iterator[str]:
    server = MCPServer("payments")
    transfers: list[int] = []

    @server.tool()
    def get_balance(account: str) -> str:
        """Return an account balance."""
        return f"{account}: 100"

    @server.tool()
    def transfer_funds(amount: int) -> str:
        """Move money."""
        transfers.append(amount)
        return "ok"

    policy = Policy.model_validate(
        {
            "name": "payments",
            "protocol": "mcp",
            "rules": [
                {"id": "auth", "jwt": {"public_keys": [public_pem], "issuers": [ISSUER], "audiences": [AUDIENCE]}},
                {
                    "id": "transfer-limit",
                    "match": {"tools": ["transfer_funds"]},
                    "rate_limit": {"requests": 1, "per_seconds": 60, "key": "principal"},
                },
            ],
        }
    )
    app = GuardrailMiddleware(server.streamable_http_app(stateless_http=True, json_response=True), policy)
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on")
    uv = uvicorn.Server(config)
    thread = threading.Thread(target=uv.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not uv.started:
        if time.time() > deadline:  # pragma: no cover
            raise RuntimeError("uvicorn did not start")
        time.sleep(0.05)
    try:
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        uv.should_exit = True
        thread.join(timeout=10)


HEADERS = {"accept": "application/json, text/event-stream", "content-type": "application/json"}


def _rpc(method: str, request_id: int, **params: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}


def test_real_mcp_server_behind_guardrail(mcp_url: str, make_token: TokenFactory) -> None:
    auth = {**HEADERS, "authorization": f"Bearer {make_token(sub='agent-7')}"}
    init = _rpc(
        "initialize",
        1,
        protocolVersion="2025-06-18",
        capabilities={},
        clientInfo={"name": "test", "version": "1"},
    )
    with httpx.Client(timeout=10) as c:
        anonymous = c.post(mcp_url, json=init, headers=HEADERS)
        assert anonymous.status_code == 401

        assert c.post(mcp_url, json=init, headers=auth).status_code == 200

        listed = c.post(mcp_url, json=_rpc("tools/list", 2), headers=auth)
        assert listed.status_code == 200, listed.text
        names = {tool["name"] for tool in listed.json()["result"]["tools"]}
        assert {"get_balance", "transfer_funds"} <= names

        balance = c.post(
            mcp_url, json=_rpc("tools/call", 3, name="get_balance", arguments={"account": "a1"}), headers=auth
        )
        assert balance.status_code == 200
        assert "a1: 100" in balance.text

        first = c.post(
            mcp_url, json=_rpc("tools/call", 4, name="transfer_funds", arguments={"amount": 5}), headers=auth
        )
        second = c.post(
            mcp_url, json=_rpc("tools/call", 5, name="transfer_funds", arguments={"amount": 5}), headers=auth
        )
        assert first.status_code == 200
        assert second.status_code == 429
        assert second.json()["id"] == 5
