# ADR 0003: Fail closed

- Status: accepted
- Date: 2026-12-13

## Context

A guardrail that allows traffic when it cannot decide is not a guardrail.

## Decision

- Identity provider or JWKS unavailable: 503, request not forwarded.
- HMAC secret environment variable missing: 503.
- Body larger than `max_body_bytes`: 413.
- Ambiguous JSON (duplicate keys): 400.
- Client address unknown while an `ip_filter` applies: 403.
- WebSocket upgrade: refused.

## Consequences

Misconfiguration shows up as denied requests and audit events, not as silent exposure.
Operators should alert on 503 responses from the guardrail.
