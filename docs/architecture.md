# Architecture

This document is for engineers who operate, extend, or review `gateway-guardrails`.

## Problem

Enterprises already govern their APIs at a gateway: Azure API Management or MuleSoft
Flex Gateway enforce JWT validation, IP allowlists, header checks, and rate limits that
security teams reviewed and approved. When the same capabilities are exposed to AI agents
through the Model Context Protocol (MCP) or Agent2Agent (A2A), those controls usually do
not follow:

- MCP servers and A2A agents often run beside the gateway, not behind it.
- Gateway policies are written for REST paths and HTTP verbs; MCP and A2A send every
  request as `POST /mcp` or `POST /` with a JSON-RPC body, so path-based policies cannot
  tell `transfer_funds` from `get_balance`.

`gateway-guardrails` closes that gap. It **translates the gateway policies you already have**
into a protocol-aware guardrail policy and **enforces it on each JSON-RPC call**: per
tool, per method, and per authenticated agent.

## System context

```mermaid
flowchart LR
    subgraph Existing["Existing API governance"]
        APIM["Azure APIM<br/>policy XML"]
        MULE["MuleSoft Flex Gateway<br/>declarative YAML"]
    end

    subgraph Build["Build time (CI)"]
        IMP["gateway-guardrails import<br/>+ findings report"]
        POL[("guardrails.yaml<br/>versioned policy")]
        REVIEW{{"Review findings<br/>--fail-on unsupported"}}
    end

    subgraph Runtime["Runtime"]
        AGENT["AI agent / MCP client<br/>A2A client agent"]
        GR["Guardrail<br/>(middleware or sidecar)"]
        SRV["MCP server /<br/>A2A agent"]
        IDP["Identity provider<br/>OIDC / JWKS"]
        REDIS[("Redis<br/>shared counters")]
        OBS["Logs / OpenTelemetry"]
    end

    APIM --> IMP
    MULE --> IMP
    IMP --> POL
    IMP --> REVIEW
    POL --> GR
    AGENT -- "JSON-RPC over HTTP" --> GR
    GR -- "allowed calls, body unchanged" --> SRV
    GR -. "signing keys (cached)" .-> IDP
    GR -. "fixed-window counters" .-> REDIS
    GR -. "audit events" .-> OBS
```

## Components

```mermaid
flowchart TB
    subgraph pkg["gateway_guardrails"]
        direction TB
        CLI["cli.py<br/>import · validate · serve"]
        subgraph importers["importers/"]
            APIMI["apim.py"]
            MULEI["mulesoft.py"]
            FIND["findings.py<br/>Builder · Finding"]
        end
        POLICY["policy.py<br/>strict Pydantic schema"]
        MW["middleware.py<br/>ASGI, body buffer + replay"]
        RPC["jsonrpc.py<br/>parse calls, reject duplicate keys"]
        ENG["engine.py<br/>phased evaluation"]
        JWT["jwt_auth.py<br/>PyJWT, JWKS, OIDC discovery"]
        RL["ratelimit.py<br/>in-memory · Redis"]
        AUD["audit.py<br/>JSON log + OTel span attrs"]
        PROXY["proxy.py<br/>streaming reverse proxy"]
    end

    CLI --> importers
    importers --> POLICY
    CLI --> PROXY
    PROXY --> MW
    MW --> RPC
    MW --> ENG
    MW --> AUD
    ENG --> JWT
    ENG --> RL
    ENG --> POLICY
```

| Module | Responsibility |
|---|---|
| `policy.py` | The single source of truth. Unknown fields are rejected, every rule has exactly one control, insecure JWT configurations (`none`, mixed HMAC and public keys) fail validation. |
| `importers/` | Read a gateway document and emit a policy plus a finding (`exact`, `approximate`, `manual`, `unsupported`) for every element read. Nothing is dropped silently. |
| `middleware.py` | Pure ASGI. Buffers the body up to `max_body_bytes`, builds a `RequestContext`, asks the engine, and either replays the untouched body to the app or returns a JSON-RPC error. |
| `engine.py` | Evaluates rules in fixed phases and returns a `Decision`. Stateless apart from the limiter. |
| `jwt_auth.py` | Token extraction, signature and claim validation, key retrieval with caching. Fails closed (503) when keys cannot be fetched. |
| `ratelimit.py` | Fixed-window counters, matching APIM and MuleSoft semantics. Redis backend for multi-replica deployments. |
| `proxy.py` | Streaming reverse proxy for the sidecar mode. Server-sent events pass through unbuffered. |

## Request flow

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent (MCP/A2A client)
    participant G as GuardrailMiddleware
    participant E as GuardrailEngine
    participant I as Identity provider
    participant R as Rate limiter
    participant S as MCP server / A2A agent

    A->>G: POST /mcp {"method":"tools/call","params":{"name":"transfer_funds"}}
    G->>G: read body (≤ max_body_bytes), reject duplicate JSON keys
    G->>E: RequestContext(path, headers, client_ip, calls)
    E->>E: phase 1 ip_filter · phase 2 require_headers
    E->>I: phase 3 jwt (JWKS fetched once, then cached)
    I-->>E: signing key
    E->>R: phase 4 rate_limit key=principal
    R-->>E: allowed / retry_after
    alt allowed
        E-->>G: Decision(allowed)
        G->>S: original request, identical body
        S-->>A: response (streamed)
    else denied
        E-->>G: Decision(status, rule_id, reason)
        G-->>A: HTTP 401/403/429 + JSON-RPC error {data: {guardrail: rule_id}}
    end
    G->>G: audit event (never the token or body)
```

## Design decisions

The reasoning behind the main choices is recorded as ADRs:

- [ADR 0001: Translate gateway policies instead of inventing a new policy language](adr/0001-translate-gateway-policies.md)
- [ADR 0002: Fixed evaluation phases, independent of rule order](adr/0002-fixed-evaluation-phases.md)
- [ADR 0003: Fail closed](adr/0003-fail-closed.md)
- [ADR 0004: Two deployment modes, one engine](adr/0004-deployment-modes.md)

## Security properties

| Threat | Mitigation |
|---|---|
| Parser differential (`{"name":"safe","name":"transfer_funds"}`) | Bodies with duplicate JSON keys are rejected with 400 before evaluation. |
| JWT algorithm confusion | `none` is never accepted; HMAC algorithms cannot be combined with public keys; verified by a test that forges an HS256 token with the public key. |
| Rate-limit exhaustion by anonymous traffic | Authentication always runs before rate limiting, whatever the rule order. |
| Spoofed `X-Forwarded-For` | Off by default. When enabled, the address is taken `trusted_hops` from the right, which a client cannot forge. |
| Oversized bodies | Rejected with 413 at `max_body_bytes` (default 1 MiB), checked against `Content-Length` and while streaming. |
| XML attacks in imported policies | Parsed with `defusedxml` (no entities, no external resources). |
| Secret leakage | Importers never copy symmetric keys; they reference an environment variable and emit a `manual` finding. Audit events never include tokens or bodies. |
| Unreachable identity provider | Requests fail with 503 instead of being let through. |
| WebSocket bypass | WebSocket connections are refused (MCP and A2A do not use them). |

## Extending

**New importer.** Add `importers/<source>.py` with a function returning `ImportResult`,
register it in `importers/__init__.py`, and record a finding for every element you read.
Mark a translation `exact` only when the guardrail behaves identically.

**New control.** Add a model to `policy.py`, a phase in `engine.py`, and tests for both
the allow and deny paths. Controls that read the body must not consume it; the middleware
replays the buffered body to the app.
