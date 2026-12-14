# ADR 0001: Translate gateway policies instead of inventing a new policy language

- Status: accepted
- Date: 2026-12-13

## Context

Several open-source projects already enforce guardrails on MCP traffic, each with its
own policy format. Enterprises adopting MCP and A2A already have approved, audited
policies in Azure API Management and MuleSoft. Re-writing those by hand for every agent
endpoint is slow, error-prone, and drifts from what the security team signed off.

## Decision

The primary input is the gateway policy the organization already runs. Importers map it
to a small, strict YAML schema that the engine enforces. Every source element produces a
finding with one of four statuses, so reviewers can see exactly what is and is not
enforced. The native YAML stays available for teams without a gateway.

## Consequences

- Fidelity matters more than coverage: an element is `exact` only when behavior is
  identical; anything else is labelled `approximate`, `manual`, or `unsupported`.
- Gateway expression languages (APIM C# expressions, MuleSoft DataWeave) are not
  executed. Well-known patterns are recognised; the rest are reported as unsupported.
- CI can block deployments that would silently lose a control (`--fail-on unsupported`).
