"""Minimal JSON-RPC 2.0 parsing for MCP and A2A requests."""

from __future__ import annotations

import json
from typing import Any

from .engine import Call


class AmbiguousRequestError(ValueError):
    """The body could be read differently by the guardrail and the upstream server."""


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AmbiguousRequestError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def parse_calls(body: bytes) -> list[Call] | None:
    """Return the calls in a JSON-RPC request body, or ``None`` if it is not JSON-RPC.

    Notifications and responses (objects without ``method``) are ignored; a body made
    only of those yields an empty list.

    Raises :class:`AmbiguousRequestError` for JSON with duplicate keys: parsers disagree
    on which value wins, so ``{"name": "safe", "name": "dangerous"}`` could pass the
    guardrail as one tool and run upstream as another.
    """
    if not body.strip():
        return None
    try:
        payload = json.loads(body, object_pairs_hook=_reject_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    items = payload if isinstance(payload, list) else [payload]
    if not items or not all(isinstance(item, dict) for item in items):
        return None
    calls: list[Call] = []
    for item in items:
        method = item.get("method")
        if not isinstance(method, str):
            continue
        calls.append(Call(method=method, tool=_tool_name(method, item.get("params")), id=item.get("id")))
    return calls


def _tool_name(method: str, params: Any) -> str | None:
    if method != "tools/call" or not isinstance(params, dict):
        return None
    name = params.get("name")
    return name if isinstance(name, str) else None


def error_body(request_id: Any, status: int, message: str, rule_id: str | None) -> bytes:
    """A JSON-RPC error object carrying the guardrail decision."""
    code = {401: -32001, 403: -32003, 413: -32013, 429: -32029, 503: -32053}.get(status, -32000)
    error: dict[str, Any] = {"code": code, "message": message}
    if rule_id:
        error["data"] = {"guardrail": rule_id}
    return json.dumps({"jsonrpc": "2.0", "id": request_id, "error": error}).encode()
