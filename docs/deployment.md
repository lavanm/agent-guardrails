# Deployment

## 1. In-process middleware (Python ASGI servers)

```python
from mcp.server.mcpserver import MCPServer
from gateway_guardrails import GuardrailMiddleware, RedisRateLimiter

server = MCPServer("payments")
# ... @server.tool() definitions ...

app = GuardrailMiddleware(
    server.streamable_http_app(),
    "guardrails.yaml",
    limiter=RedisRateLimiter.from_url("redis://redis:6379/0"),  # omit for a single replica
)
# uvicorn module:app
```

The same wrapper works for A2A servers built with the A2A Python SDK, or any other ASGI app.

## 2. Sidecar container (any language)

```bash
docker run -p 8080:8080 \
  -v "$PWD/guardrails.yaml:/etc/agent-guardrails/policy.yaml:ro" \
  -e GATEWAY_GUARDRAILS_JWT_SECRET \
  ghcr.io/lavanm/agent-guardrails:0.1.0 \
  --upstream http://mcp-server:8000 --redis-url redis://redis:6379/0
```

The image runs as UID 10001, exposes `/healthz` and `/readyz`, and streams responses, so
Streamable HTTP and A2A `message/stream` events are not buffered.

## 3. Kubernetes (Helm)

```bash
helm install payments-guardrail oci://ghcr.io/lavanm/charts/agent-guardrails \
  --version 0.1.0 \
  --set upstream=http://payments-mcp:8000 \
  --set redis.existingSecret=guardrail-redis \
  --set-file policy=guardrails.yaml
```

The chart sets a read-only root filesystem, drops all capabilities, disables the service-account
token, adds a PodDisruptionBudget, and restarts pods when the policy changes. It refuses to render
without `upstream`, and prints a warning when several replicas run without Redis.

## Production checklist

- [ ] `gateway-guardrails import … --fail-on unsupported` runs in CI, and the findings were reviewed.
- [ ] Secrets referenced by `hmac_secret_env` come from a secret store, never from the policy file.
- [ ] More than one replica uses `--redis-url` (otherwise limits multiply by the replica count).
- [ ] `client_ip.source: x-forwarded-for` only when you control the proxies, with `trusted_hops` set to their number.
- [ ] Alerts on 503 responses (identity provider unreachable) and on spikes of 401/403/429 in the audit log.
- [ ] The MCP/A2A server is not reachable except through the guardrail (NetworkPolicy or private networking).

## Observability

Every decision is logged as JSON on the `gateway_guardrails.audit` logger (allowed at INFO, denied at
WARNING). With `opentelemetry-api` installed (`pip install 'gateway-guardrails[otel]'`), the same
fields are added to the active span as `guardrail.*` attributes.
