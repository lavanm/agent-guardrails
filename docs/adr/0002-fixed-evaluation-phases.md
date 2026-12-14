# ADR 0002: Fixed evaluation phases, independent of rule order

- Status: accepted
- Date: 2026-12-13

## Context

If rules ran in the order they are listed, a policy that lists a rate limit before JWT
validation would let unauthenticated traffic exhaust an agent's budget, and a principal
keyed limit would have no principal to key on.

## Decision

The engine always runs `ip_filter`, then `require_headers`, then `jwt`, then
`rate_limit`. Within a phase, rules run in listed order. The first failing control
denies the request. A JSON-RPC batch is denied as a whole if any call is denied.

## Consequences

Policies behave the same regardless of how importers or people order rules. Rate-limit
budgets are only consumed by requests that passed every other control.
