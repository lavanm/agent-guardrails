# Importers

```bash
gateway-guardrails import apim     policy.xml          -o guardrails.yaml
gateway-guardrails import apim     operation.xml       --tool transfer_funds   # operation-scope policy
gateway-guardrails import mulesoft flex-gateway.yaml   --protocol a2a
gateway-guardrails import raml     orders-api.raml \
  --openid-config-url https://login.microsoftonline.com/<tenant>/v2.0/.well-known/openid-configuration \
  --audience api://orders-mcp [--issuer ...] [--tool-map tools.yaml]
```

Every source element produces one or more findings, printed to stderr:

| Status | Meaning | Default CI behavior |
|---|---|---|
| `exact` | Same behavior as the gateway. | pass |
| `approximate` | Enforced; behavior differs in a documented way. | pass |
| `manual` | Needs an operator action before it is enforced (for example, set a secret). | pass |
| `unsupported` | Not enforced. | **fail** (exit 3) |

Use `--fail-on manual` or `--fail-on approximate` for stricter pipelines, `--findings json` for machine-readable output.

## Azure API Management

Only `<inbound>` is translated. `<backend>`, `<outbound>`, and `<on-error>` children are reported as unsupported.

| APIM element | Guardrail | Status |
|---|---|---|
| `<base />` | none | manual: import the parent scope too |
| `<ip-filter action="allow\|forbid">` with `<address>` / `<address-range>` | `ip_filter.allow` / `ip_filter.deny` (ranges become CIDRs) | exact |
| `<check-header>` | `require_headers` | exact; approximate with `ignore-case="true"` |
| `<validate-jwt>` + `<openid-config>` | `jwt.openid_config_url`, `algorithms: [RS256]` | approximate (algorithm list) |
| `<validate-jwt>` + `<key n= e=>` | `jwt.public_keys` (PEM) | exact |
| `<validate-jwt>` + symmetric `<key>` | `jwt.hmac_secret_env` (key **not** copied) | manual |
| `<validate-jwt>` `<audiences>`, `<issuers>`, `<required-claims>` | `audiences`, `issuers`, `required_claims` / `require` | exact; `match="any"` with several values is unsupported |
| `<validate-azure-ad-token tenant-id>` | `jwt` with Entra ID discovery and v1/v2 issuers | approximate; `client-application-ids` is manual |
| `<rate-limit calls renewal-period>` | `rate_limit` keyed by `principal` | approximate (subscription becomes JWT subject) |
| `<rate-limit>` `<api><operation name calls renewal-period>` | `rate_limit` scoped to `match.tools: [operation]` | approximate (tool name = operation name) |
| `<rate-limit-by-key>` / `<quota-by-key>` counter-key `context.Request.IpAddress` | `key: ip` | exact |
| counter-key `Headers.GetValueOrDefault("X-…")` | `key: header:x-…` | exact |
| counter-key with `AsJwt()…Subject` | `key: principal` | exact |
| counter-key with `Subscription` | `key: principal` | approximate |
| `<quota calls renewal-period>` | `rate_limit` keyed by `principal` | approximate |
| `bandwidth`, `increment-condition`, other `@(…)` expressions, `<choose>` | none | unsupported |

## MuleSoft Flex Gateway (Local Mode)

Reads `ApiInstance` (`spec.policies`) and `PolicyBinding` resources, or a bare list of `policyRef`/`config` entries.

| Flex policy | Guardrail | Status |
|---|---|---|
| `rate-limiting-flex` `rateLimits[]` | one `rate_limit` per window | exact |
| `keySelector` absent | `key: global` | exact |
| `keySelector: "#[attributes.headers['x']]"` | `key: header:x` | exact |
| `keySelector: "#[attributes.method]"` | `key: method` (JSON-RPC method) | approximate |
| `clusterizable: true` | run with `--redis-url` | approximate |
| `jwt-validation-flex` RSA/ES/HMAC 256/384/512 | `jwt.algorithms` | exact |
| `jwtKeyOrigin: jwks` + `jwksUrl` + `jwksServiceTimeToLive` | `jwks_url`, `jwks_cache_seconds` | exact |
| `jwtKeyOrigin: text` (RSA/ES public key) | `public_keys` | exact |
| HMAC `textKey` | `hmac_secret_env` (key **not** copied) | manual |
| `jwtOrigin: customExpression` with `#[attributes.headers['x']]` | `header: x`, `scheme: null` | exact |
| `validateAudClaim` / `supportedAudiences` | `audiences` | exact |
| `mandatoryExpClaim` / `mandatoryNbfClaim` | `require` | exact |
| `mandatoryCustomClaims` with literal values | `required_claims` | exact; DataWeave values are unsupported |
| `ip-allowlist-flex` / `ip-blocklist-flex` (including `192.168.2` style prefixes) | `ip_filter` | exact with `remoteAddress`; approximate with the default `x-forwarded-for` |
| `http-basic-authentication-flex`, `client-id-enforcement-flex` | none | manual |
| `rate-limiting-sla-based-flex`, other policies | none | unsupported |
| Path/method `rules` on a policy | control applies to every call (stricter) | approximate |

## MuleSoft RAML 1.0 API specifications

The Flex Gateway importer reads the *policies* applied to an API. The RAML importer reads
the *specification* itself: what the API designers declared about who may call each method.
When the API is exposed to agents as MCP tools (one tool per resource and method), those
declarations become per-tool guardrails.

| RAML | Guardrail | Status |
|---|---|---|
| `securitySchemes` of type `OAuth 2.0`, applied with `securedBy` (API, resource, or method level) | a `jwt` rule for every OAuth-protected tool | exact; approximate when some methods are unsecured |
| `securedBy: [oauth: {scopes: [orders:write]}]` on a method | `jwt` rule scoped to that tool with `required_claims: {scope: orders:write}` | exact; several scopes on one method are all required (stricter) |
| `securedBy: [oauth, null]` (token optional) | token required | approximate (stricter) |
| `Pass Through` / `x-…` scheme with `client_id` headers, or the `client-id-required` trait | `require_headers` on those tools | approximate: presence only; credential validation stays in API Manager |
| `rate-limited` trait | none | manual: the numbers live in API Manager; import the Flex Gateway or APIM policy |
| `Basic Authentication` | none | manual |
| other custom schemes | none | unsupported |
| `!include` | never followed | manual: inline security declarations you want translated |

RAML does not record the identity provider. Pass `--openid-config-url` (and `--issuer`,
`--audience`). Without it, the policy uses a placeholder URL that makes every OAuth-protected
call fail closed, and a `manual` finding says so.

Tool names default to `<method>_<path>` (`POST /orders/{orderId}/refunds` becomes
`post_orders_orderid_refunds`). If your MCP server names tools differently, pass a map:

```yaml
# tools.yaml
"POST /orders": create_order
"DELETE /orders/{orderId}": cancel_order
```

Map entries that match no method in the specification are reported, so renames do not drift silently.

## What "approximate" means in practice

MCP and A2A put every operation behind one HTTP endpoint. Gateway concepts that depend on
the HTTP path or verb, such as per-operation limits or `#[attributes.method]` selectors,
are mapped to their JSON-RPC equivalent: the MCP tool name or the JSON-RPC method.
Review those findings to confirm that the tool names match your gateway's operation names.
