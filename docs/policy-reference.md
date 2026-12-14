# Policy reference

A policy is a YAML document. Validate it with `gateway-guardrails validate guardrails.yaml`.

```yaml
version: 1                    # required to be 1
name: payments-mcp            # used in audit events and rate-limit keys
protocol: mcp                 # mcp | a2a (recorded in audit events)
max_body_bytes: 1048576       # larger requests get 413
public_paths:                 # exact paths that bypass the policy
  - /.well-known/agent-card.json
  - /.well-known/agent.json
  - /healthz
  - /readyz
client_ip:
  source: peer                # peer | x-forwarded-for
  trusted_hops: 1             # proxies you operate (x-forwarded-for only)
rules:
  - id: entra-id              # lowercase, unique
    description: Agents must present an Entra ID token for this API
    jwt: { ... }
  - id: transfer-limit
    match:
      tools: [transfer_funds]
    rate_limit: { requests: 5, per_seconds: 60, key: principal }
```

Each rule has an `id`, an optional `match`, and **exactly one** control.

## `match`

| Field | Meaning |
|---|---|
| `methods` | JSON-RPC methods, for example `tools/call`, `resources/read` (MCP), or the A2A methods your SDK version uses: `message/send`, `message/stream`, `tasks/get` (A2A 0.3) or `SendMessage`, `GetTask` (A2A 1.0). |
| `tools` | MCP tool names. Only matches `tools/call` requests. |

An empty `match` applies to every request, including `GET` requests (the MCP event stream) and bodies that are not JSON-RPC.

Method and tool matching needs the JSON-RPC transport. A2A servers using the gRPC or HTTP+JSON (REST) bindings are only covered by catch-all rules.

## Controls

Controls always run in this order, whatever the rule order: `ip_filter`, `require_headers`, `jwt`, `rate_limit`.

### `jwt`

| Field | Default | Notes |
|---|---|---|
| `jwks_url` / `openid_config_url` / `public_keys` / `hmac_secret_env` | none | exactly one |
| `algorithms` | `[RS256]` | `none` is rejected; HMAC only with `hmac_secret_env` |
| `issuers`, `audiences` | `[]` | checked when non-empty |
| `required_claims` | `{}` | `claim: value` or `claim: [values]` (all must be present). `scope`/`scp` strings are split on spaces. Failure is 403. |
| `require` | `[exp]` | claims that must be present |
| `header`, `scheme` | `authorization`, `Bearer` | set `scheme: null` for a raw token header |
| `leeway_seconds` | `30` | clock skew, max 300 |
| `jwks_cache_seconds` | `300` | key and discovery cache |

The first passing `jwt` rule sets the **principal** (`sub` claim) used by `key: principal`.

### `rate_limit`

Fixed window: `requests` per `per_seconds`. `key` is one of:

| Key | One budget per |
|---|---|
| `global` | whole policy |
| `principal` | JWT `sub` (anonymous callers: per client address) |
| `ip` | client address |
| `method` | JSON-RPC method |
| `header:<name>` | header value |

In a batch, each matching call consumes one request.

### `ip_filter`

`allow` and/or `deny` lists of addresses or CIDRs (IPv4 and IPv6). `deny` wins.

### `require_headers`

`header: [accepted values]`. An empty list only requires the header to be present. Values are compared case-sensitively.

## Responses

Denied requests get a JSON-RPC error with the HTTP status:

| Status | JSON-RPC code | When |
|---|---|---|
| 400 | -32000 | duplicate JSON keys |
| 401 | -32001 | missing or invalid token (`WWW-Authenticate: Bearer` is set) |
| 403 | -32003 | IP, header, or claim check failed |
| 413 | -32013 | body too large |
| 429 | -32029 | rate limit (`Retry-After` is set) |
| 503 | -32053 | identity provider or secret unavailable |

`error.data.guardrail` names the rule that denied the request.
