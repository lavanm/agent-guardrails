"""An MCP server protected by gateway-guardrails, in-process.

Run:
    pip install 'gateway-guardrails[proxy]' mcp
    gateway-guardrails import apim ../apim/payments-api-policy.xml -o guardrails.yaml --fail-on never
    uvicorn mcp_server_with_guardrails:app --port 8000
"""

from __future__ import annotations

import os

from mcp.server.mcpserver import MCPServer

from gateway_guardrails import GuardrailMiddleware, InMemoryRateLimiter, RedisRateLimiter

server = MCPServer("payments")


@server.tool()
def get_balance(account: str) -> str:
    """Return the balance of an account."""
    return f"{account}: 1,250.00 USD"


@server.tool()
def transfer_funds(source: str, destination: str, amount: float) -> str:
    """Move money between accounts."""
    return f"transferred {amount:.2f} from {source} to {destination}"


redis_url = os.environ.get("REDIS_URL")
limiter = RedisRateLimiter.from_url(redis_url) if redis_url else InMemoryRateLimiter()

app = GuardrailMiddleware(
    server.streamable_http_app(),
    os.environ.get("GUARDRAILS_POLICY", "guardrails.yaml"),
    limiter=limiter,
)
