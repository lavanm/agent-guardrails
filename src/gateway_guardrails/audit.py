"""Structured audit events for every guardrail decision.

Events go to the ``gateway_guardrails.audit`` logger as single-line JSON. Tokens and
request bodies are never logged. When OpenTelemetry is installed, the decision is
also recorded on the current span.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any

from .engine import Decision, RequestContext

logger = logging.getLogger("gateway_guardrails.audit")

try:  # pragma: no cover - optional dependency
    from opentelemetry import trace as _otel_trace
except ImportError:  # pragma: no cover
    _otel_trace = None  # type: ignore[assignment]


def record(
    policy_name: str,
    protocol: str,
    ctx: RequestContext,
    decision: Decision,
    *,
    started: float,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "event": "guardrail.decision",
        "policy": policy_name,
        "protocol": protocol,
        "allowed": decision.allowed,
        "status": decision.status,
        "rule": decision.rule_id,
        "reason": decision.reason,
        "path": ctx.path,
        "methods": sorted({c.method for c in ctx.calls}),
        "tools": sorted({c.tool for c in ctx.calls if c.tool}),
        "subject": decision.subject,
        "client_ip": str(ctx.client_ip) if ctx.client_ip else None,
        "rules_evaluated": list(decision.evaluated),
        "latency_ms": round((time.perf_counter() - started) * 1000, 3),
    }
    level = logging.INFO if decision.allowed else logging.WARNING
    if logger.isEnabledFor(level):
        logger.log(level, json.dumps(event, default=str))
    if _otel_trace is not None:
        span = _otel_trace.get_current_span()
        if span.is_recording():
            span.set_attributes(
                {
                    f"guardrail.{k}": v if isinstance(v, (str, bool, int, float)) else json.dumps(v)
                    for k, v in event.items()
                    if v is not None and k != "event"
                }
            )
    return event
