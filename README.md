# gateway-guardrails

[![CI](https://github.com/lavanm/agent-guardrails/actions/workflows/ci.yml/badge.svg)](https://github.com/lavanm/agent-guardrails/actions/workflows/ci.yml)
[![CodeQL](https://github.com/lavanm/agent-guardrails/actions/workflows/codeql.yml/badge.svg)](https://github.com/lavanm/agent-guardrails/actions/workflows/codeql.yml)
[![PyPI](https://img.shields.io/pypi/v/gateway-guardrails)](https://pypi.org/project/gateway-guardrails/)
[![Python](https://img.shields.io/pypi/pyversions/gateway-guardrails)](https://pypi.org/project/gateway-guardrails/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Bring the API-gateway policies you already trust to your AI agents.**

The Python package is `gateway-guardrails` on PyPI. The container image and Helm chart are
published as `agent-guardrails`.

`gateway-guardrails` translates **Azure API Management** policies, **MuleSoft Flex Gateway**
policies, and **MuleSoft RAML** API specifications into guardrails for **MCP** servers and
**A2A** agents, and enforces them on every JSON-RPC call: per tool, per method, per
authenticated agent.

```bash
pip install gateway-guardrails
gateway-guardrails import apim payments-api-policy.xml -o guardrails.yaml
```

```text
exact        inbound/ip-filter[1]: uses the connecting peer address, as APIM does
exact        inbound/check-header[1]: header check translated
approximate  inbound/validate-jwt[1]: algorithms set to RS256; add others if your identity provider uses them
approximate  inbound/rate-limit[1]/api[1]/operation[1]: scoped to MCP tool 'transfer_funds'; ...
manual       inbound/base[1]: <base/> inherits policies from the parent scope; export and import those documents too
unsupported  inbound/set-header[1]: <set-header> is not a guardrail control
summary: 3 exact, 3 approximate, 1 manual, 2 unsupported
```

## Why

Your gateway already enforces JWT validation, IP allowlists, tenant headers, and rate limits
that your security team reviewed. When the same APIs are exposed to agents over MCP or A2A,
those controls rarely follow:

- MCP servers and A2A agents often run **beside** the gateway, not behind it.
- Every MCP and A2A request is `POST /mcp` (or `POST /`) with a JSON-RPC body, so
  path-based gateway rules cannot tell `get_balance` from `transfer_funds`.

`gateway-guardrails` keeps one source of truth (your gateway policy), makes the translation
reviewable (a finding for every element, and CI fails on anything not enforced), and
enforces it where agents actually connect.

```mermaid
flowchart LR
    APIM["Azure APIM<br/>policy XML"] --> IMP["gateway-guardrails import"]
    MULE["MuleSoft Flex<br/>Gateway YAML"] --> IMP
    IMP --> POL[("guardrails.yaml")]
    IMP --> F{{"findings<br/>exact · approximate · manual · unsupported"}}
    AGENT["AI agent<br/>MCP / A2A client"] -->|JSON-RPC| GR["Guardrail<br/>middleware or sidecar"]
    POL --> GR
    GR -->|allowed calls| SRV["MCP server /<br/>A2A agent"]
    GR -.-> IDP["OIDC / JWKS"]
    GR -.-> R[("Redis")]
    GR -.-> OBS["audit log / OTel"]
```

## Features

- **Importers** for Azure APIM (`validate-jwt`, `validate-azure-ad-token`, `ip-filter`,
  `check-header`, `rate-limit` including per-operation limits, `rate-limit-by-key`, `quota`)
  and MuleSoft Flex Gateway (`jwt-validation-flex`, `rate-limiting-flex`, `ip-allowlist-flex`,
  `ip-blocklist-flex`). See [the mapping tables](docs/importers.md).
- **RAML 1.0 specifications**: OAuth 2.0 `securedBy` scopes per method become per-tool scope
  checks; client-ID schemes and traits become header requirements; `!include` is never followed.
- **Protocol-aware rules**: scope any control to MCP tools (`transfer_funds`) or JSON-RPC
  methods (`message/send`).
- **JWT validation** via OIDC discovery, JWKS, or PEM keys, with issuer, audience, and claim
  checks. Rejects `alg: none` and algorithm confusion.
- **Rate limits** per agent, client address, header, method, or globally; Redis for multiple replicas.
- **Fails closed**: identity provider down means 503, never "let it through".
- **Hardened parsing**: duplicate JSON keys are rejected (no parser-differential tool smuggling),
  body size limits, `defusedxml` for imports.
- **Two deployment modes**, one engine: ASGI middleware in-process, or a streaming
  reverse-proxy sidecar (container image and Helm chart) for servers in any language.
- **Audit events** as JSON logs and OpenTelemetry span attributes. Tokens and bodies are never logged.

## Quick start

### 1. Create a policy

From a gateway policy:

```bash
gateway-guardrails import apim policy.xml -o guardrails.yaml                  # API scope
gateway-guardrails import apim op.xml --tool transfer_funds -o op.yaml        # operation scope
gateway-guardrails import mulesoft flex-gateway.yaml --protocol a2a -o guardrails.yaml
gateway-guardrails import raml orders-api.raml --openid-config-url <idp>/.well-known/openid-configuration -o guardrails.yaml
```

Or by hand:

```yaml
name: payments-mcp
protocol: mcp
rules:
  - id: entra-id
    jwt:
      openid_config_url: https://login.microsoftonline.com/<tenant>/v2.0/.well-known/openid-configuration
      issuers: [https://login.microsoftonline.com/<tenant>/v2.0]
      audiences: [api://payments-mcp]
      required_claims: {roles: Payments.Agent}
  - id: transfer-limit
    match: {tools: [transfer_funds]}
    rate_limit: {requests: 5, per_seconds: 60, key: principal}
```

`gateway-guardrails validate guardrails.yaml` checks it. Full schema: [policy reference](docs/policy-reference.md).

### 2. Enforce it

**In-process** (any Python ASGI MCP or A2A server):

```python
from mcp.server.mcpserver import MCPServer
from gateway_guardrails import GuardrailMiddleware

server = MCPServer("payments")

@server.tool()
def transfer_funds(source: str, destination: str, amount: float) -> str: ...

app = GuardrailMiddleware(server.streamable_http_app(), "guardrails.yaml")
```

**As a sidecar** (any language):

```bash
docker run -p 8080:8080 -v "$PWD/guardrails.yaml:/etc/agent-guardrails/policy.yaml:ro" \
  ghcr.io/lavanm/agent-guardrails:0.1.0 --upstream http://mcp-server:8000
```

**On Kubernetes**:

```bash
helm install payments-guardrail oci://ghcr.io/lavanm/charts/agent-guardrails --version 0.1.0 \
  --set upstream=http://payments-mcp:8000 --set-file policy=guardrails.yaml
```

Denied calls get a JSON-RPC error that names the rule:

```json
{"jsonrpc": "2.0", "id": 7, "error": {"code": -32029, "message": "rate limit exceeded", "data": {"guardrail": "transfer-limit"}}}
```

## Use it from a coding agent

[`skills/gateway-guardrails/SKILL.md`](skills/gateway-guardrails/SKILL.md) teaches coding agents
(Claude Code and others that support skills) to find your gateway policies, import them,
resolve the findings with you, wire in the middleware or sidecar, and add tests.

## Documentation

- [Architecture](docs/architecture.md): components, request flow, threat model, ADRs
- [Importers](docs/importers.md): what maps to what, and how faithfully
- [Policy reference](docs/policy-reference.md)
- [Deployment](docs/deployment.md): middleware, Docker, Helm, production checklist

## Status

Beta (0.x). The policy schema is versioned (`version: 1`) and will stay backward compatible within 0.x minor releases.
Contributions, especially new importers (Kong, Apigee, AWS API Gateway), are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache-2.0](LICENSE)
