# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-13

### Added

- Policy schema with JWT, IP filter, header, and fixed-window rate-limit controls, scoped by
  JSON-RPC method or MCP tool.
- Azure API Management importer (`ip-filter`, `check-header`, `validate-jwt`,
  `validate-azure-ad-token`, `rate-limit` including per-operation limits, `rate-limit-by-key`,
  `quota`, `quota-by-key`).
- MuleSoft RAML 1.0 importer: OAuth 2.0 `securedBy` scopes per method become per-tool scope
  checks, client-ID schemes and traits become header requirements, `!include` is reported and
  never followed; CLI options `--openid-config-url`, `--issuer`, `--audience`, `--tool-map`.
- MuleSoft Flex Gateway importer (`rate-limiting-flex`, `jwt-validation-flex`,
  `ip-allowlist-flex`, `ip-blocklist-flex`).
- Findings report with `exact` / `approximate` / `manual` / `unsupported` status and CI exit codes.
- ASGI middleware for MCP and A2A servers; streaming reverse-proxy sidecar.
- In-memory and Redis rate limiters.
- Structured audit events and OpenTelemetry span attributes.
- Container image, Helm chart, CI, release, and CodeQL workflows.
- Agent skill (`skills/gateway-guardrails/SKILL.md`).
