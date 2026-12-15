---
name: gateway-guardrails
description: Add policy-guided guardrails (JWT auth, IP filters, header checks, per-tool rate limits) to an MCP server or A2A agent, importing existing Azure APIM or MuleSoft Flex Gateway policies when the project has them. Use when someone asks to secure, rate-limit, or govern an MCP or A2A endpoint, or to carry API-gateway policies over to AI agents.
---

# Adding gateway-guardrails to a project

`gateway-guardrails` enforces a YAML policy on every JSON-RPC call to an MCP server or A2A
agent. It can generate that policy from Azure API Management policy XML or MuleSoft Flex
Gateway declarative YAML. Follow these steps in order.

## 1. Understand the service

Find out, from the code and the person:

- **Protocol**: MCP (Streamable HTTP, usually `/mcp`) or A2A (JSON-RPC, agent card at `/.well-known/agent-card.json`).
- **Runtime**: a Python ASGI app you can edit (use the middleware) or anything else (use the sidecar).
- **Replicas**: more than one replica means rate limits need Redis.
- **Existing gateway policies**: look for APIM policy XML (`<policies><inbound>…`) or MuleSoft
  files with `apiVersion: gateway.mulesoft.com/v1alpha1`, or RAML specs (first line `#%RAML 1.0`). Ask if none are in the repo; they are
  often in an infrastructure repo or exportable from the portal.

## 2. Create the policy

Install: `pip install 'gateway-guardrails[proxy,redis]'`.

**With gateway policies**, import them and read every finding:

```bash
gateway-guardrails import apim path/to/policy.xml --name <service> -o guardrails.yaml
gateway-guardrails import apim path/to/operation.xml --tool <tool_name> -o op.yaml   # operation scope
gateway-guardrails import mulesoft path/to/flex.yaml --protocol a2a -o guardrails.yaml
gateway-guardrails import raml path/to/api.raml --openid-config-url <idp>/.well-known/openid-configuration \
  --audience <api-audience> [--tool-map tools.yaml] -o guardrails.yaml
```

Exit code 3 means at least one `unsupported` finding. Do not hide it with `--fail-on never`
in CI. Report each `unsupported` and `manual` finding to the person and resolve it:

- `manual` HMAC key: the importer never copies secrets. The policy references
  `GATEWAY_GUARDRAILS_JWT_SECRET`; tell the person to load it from their secret store.
- `manual` `<base/>`: the parent scope (product/global policy) must be imported too.
- `approximate` tool scope: confirm MCP tool names equal the APIM operation names.

**Without gateway policies**, write `guardrails.yaml` by hand (see `docs/policy-reference.md`):

```yaml
name: <service>
protocol: mcp
rules:
  - id: auth
    jwt:
      openid_config_url: https://<issuer>/.well-known/openid-configuration
      issuers: [https://<issuer>]
      audiences: [<audience>]
  - id: sensitive-tool-limit
    match: {tools: [<tool>]}
    rate_limit: {requests: 10, per_seconds: 60, key: principal}
```

Always run `gateway-guardrails validate guardrails.yaml`.

## 3. Wire it in

**Python ASGI** (MCP Python SDK v2 shown; works for any ASGI app):

```python
from gateway_guardrails import GuardrailMiddleware, RedisRateLimiter
app = GuardrailMiddleware(server.streamable_http_app(), "guardrails.yaml",
                          limiter=RedisRateLimiter.from_url(os.environ["REDIS_URL"]))
```

Use `InMemoryRateLimiter()` (the default) only for a single replica.

**Any other server**: run the sidecar in front of it.

```bash
gateway-guardrails serve --policy guardrails.yaml --upstream http://localhost:8000 --port 8080
```

or the container `ghcr.io/lavanm/agent-guardrails` / Helm chart in `deploy/helm/agent-guardrails`
(`--set upstream=…`). Make sure the upstream is only reachable through the guardrail.

## 4. Verify

Add tests that call the protected endpoint and assert:

- no token → 401 with `WWW-Authenticate: Bearer`;
- valid token → 200 and the tool runs;
- exceeding a tool limit → 429 with `Retry-After`, and `error.data.guardrail` names the rule;
- a disallowed client address or missing header → 403.

`httpx.ASGITransport(app=app)` works for in-process tests.

## Rules

- Never put secrets in `guardrails.yaml`; use `hmac_secret_env` and a secret store.
- Do not set `client_ip.source: x-forwarded-for` unless the person controls the proxies in
  front of the service; set `trusted_hops` to the number of those proxies.
- Do not weaken a control to make tests pass. If a check fails, fix the configuration or ask.
