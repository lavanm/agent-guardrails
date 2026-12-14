# Importers

```bash
gateway-guardrails import apim     policy.xml          -o guardrails.yaml
gateway-guardrails import apim     operation.xml       --tool transfer_funds   # operation-scope policy
gateway-guardrails import mulesoft flex-gateway.yaml   --protocol a2a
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

## What "approximate" means in practice

MCP and A2A put every operation behind one HTTP endpoint. Gateway concepts that depend on
the HTTP path or verb, such as per-operation limits or `#[attributes.method]` selectors,
are mapped to their JSON-RPC equivalent: the MCP tool name or the JSON-RPC method.
Review those findings to confirm that the tool names match your gateway's operation names.
