# ADR 0004: Two deployment modes, one engine

- Status: accepted
- Date: 2026-12-13

## Context

Some MCP servers and A2A agents are Python ASGI apps that teams can change; many are
written in other languages or are third-party images.

## Decision

Ship the same engine two ways:

1. **Middleware**: `GuardrailMiddleware(app, policy)` wraps any ASGI app in-process.
   No extra network hop.
2. **Sidecar**: `gateway-guardrails serve` (container image and Helm chart) runs a
   streaming reverse proxy in front of any HTTP server.

## Consequences

Both modes share the policy schema, decisions, and audit format, so a team can start
with the sidecar and move in-process later without changing policies.
