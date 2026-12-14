# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through
[GitHub Security Advisories](https://github.com/lavanm/agent-guardrails/security/advisories/new).
Do not open a public issue.

Include the affected version, a policy and request that reproduce the problem (with secrets
removed), and the impact you observed. You will get an acknowledgement within 5 business days.

## Supported versions

Security fixes are released for the latest minor version.

## Scope

In scope: policy bypasses, authentication or authorization flaws, parser differentials between
the guardrail and MCP/A2A servers, secret leakage from importers or audit logs, denial of service
in the engine or proxy.

The guardrail does not replace sandboxing of tool execution, input validation inside tools, or
network isolation of the upstream server. See `docs/architecture.md` for the threat model.
