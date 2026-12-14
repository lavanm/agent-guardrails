"""Guardrail policy schema.

A policy is a versioned YAML document that every importer produces and that the
engine enforces. Validation is strict (unknown fields are rejected) so that a typo
in a security control fails at load time instead of silently weakening it.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PositiveFloat,
    PositiveInt,
    field_validator,
    model_validator,
)

Protocol = Literal["mcp", "a2a"]

DEFAULT_PUBLIC_PATHS = [
    "/.well-known/agent-card.json",
    "/.well-known/agent.json",
    "/healthz",
    "/readyz",
]

_HEADER_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_RATE_LIMIT_KEY = re.compile(r"^(global|principal|ip|method|header:[!#$%&'*+\-.^_`|~0-9A-Za-z]+)$")
_HMAC_ALGORITHMS = {"HS256", "HS384", "HS512"}
_ASYMMETRIC_ALGORITHMS = {
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
}


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Match(_Strict):
    """Selects which JSON-RPC calls a rule applies to. Empty lists match everything."""

    methods: list[str] = Field(default_factory=list)
    """JSON-RPC methods, for example ``tools/call`` (MCP) or ``message/send`` (A2A)."""

    tools: list[str] = Field(default_factory=list)
    """MCP tool names. A rule with ``tools`` only matches ``tools/call`` requests."""

    @property
    def is_catch_all(self) -> bool:
        return not self.methods and not self.tools


class RateLimit(_Strict):
    """Fixed-window rate limit, the semantics used by Azure APIM and MuleSoft gateways."""

    requests: PositiveInt
    per_seconds: PositiveFloat
    key: str = "global"
    """``global``, ``principal``, ``ip``, ``method`` (JSON-RPC method) or ``header:<name>``."""

    @field_validator("key")
    @classmethod
    def _check_key(cls, value: str) -> str:
        if not _RATE_LIMIT_KEY.match(value):
            raise ValueError("key must be global, principal, ip, method, or header:<header-name>")
        return value.lower() if value.startswith("header:") else value


class JwtAuth(_Strict):
    """Bearer-token validation. Exactly one key source must be configured."""

    issuers: list[str] = Field(default_factory=list)
    audiences: list[str] = Field(default_factory=list)
    algorithms: list[str] = Field(default_factory=lambda: ["RS256"])
    jwks_url: str | None = None
    openid_config_url: str | None = None
    public_keys: list[str] = Field(default_factory=list)
    """PEM-encoded public keys. Never place shared secrets here."""
    hmac_secret_env: str | None = None
    """Name of the environment variable that holds an HMAC secret."""
    header: str = "authorization"
    scheme: str | None = "Bearer"
    required_claims: dict[str, str | list[str]] = Field(default_factory=dict)
    """Claim name to required value. A list means the claim must contain every value."""
    require: list[str] = Field(default_factory=lambda: ["exp"])
    """Registered claims that must be present, for example ``exp`` and ``nbf``."""
    leeway_seconds: float = Field(default=30, ge=0, le=300)
    jwks_cache_seconds: PositiveInt = 300

    @field_validator("header")
    @classmethod
    def _check_header(cls, value: str) -> str:
        if not _HEADER_NAME.match(value):
            raise ValueError(f"invalid header name: {value!r}")
        return value.lower()

    @model_validator(mode="after")
    def _check_keys(self) -> JwtAuth:
        sources = [
            name
            for name, present in (
                ("jwks_url", self.jwks_url),
                ("openid_config_url", self.openid_config_url),
                ("public_keys", self.public_keys),
                ("hmac_secret_env", self.hmac_secret_env),
            )
            if present
        ]
        if len(sources) != 1:
            raise ValueError(
                "configure exactly one of jwks_url, openid_config_url, public_keys, "
                f"hmac_secret_env (found: {', '.join(sources) or 'none'})"
            )
        if not self.algorithms:
            raise ValueError("algorithms must not be empty")
        unknown = set(self.algorithms) - _HMAC_ALGORITHMS - _ASYMMETRIC_ALGORITHMS
        if unknown:
            raise ValueError(f'unsupported algorithms ("none" is never allowed): {sorted(unknown)}')
        hmac = set(self.algorithms) & _HMAC_ALGORITHMS
        if self.hmac_secret_env and hmac != set(self.algorithms):
            raise ValueError("hmac_secret_env can only be used with HS256/HS384/HS512")
        if not self.hmac_secret_env and hmac:
            raise ValueError(
                "HMAC algorithms require hmac_secret_env; mixing them with public keys "
                "enables algorithm-confusion attacks"
            )
        return self


class IpFilter(_Strict):
    allow: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = Field(default_factory=list)
    deny: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = Field(default_factory=list)

    @field_validator("allow", "deny", mode="before")
    @classmethod
    def _parse(cls, values: Any) -> Any:
        if not isinstance(values, list):
            return values
        return [ipaddress.ip_network(str(v), strict=False) for v in values]

    @model_validator(mode="after")
    def _non_empty(self) -> IpFilter:
        if not self.allow and not self.deny:
            raise ValueError("ip_filter needs at least one allow or deny entry")
        return self


class Rule(_Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,62}$")
    description: str | None = None
    match: Match = Field(default_factory=Match)
    jwt: JwtAuth | None = None
    rate_limit: RateLimit | None = None
    ip_filter: IpFilter | None = None
    require_headers: dict[str, list[str]] | None = None
    """Header name to accepted values (case-sensitive). An empty list means "present"."""

    @field_validator("require_headers")
    @classmethod
    def _check_headers(cls, value: dict[str, list[str]] | None) -> dict[str, list[str]] | None:
        if value is None:
            return None
        if not value:
            raise ValueError("require_headers must not be empty")
        for name in value:
            if not _HEADER_NAME.match(name):
                raise ValueError(f"invalid header name: {name!r}")
        return {name.lower(): values for name, values in value.items()}

    @model_validator(mode="after")
    def _one_control(self) -> Rule:
        controls = [c for c in ("jwt", "rate_limit", "ip_filter", "require_headers") if getattr(self, c) is not None]
        if len(controls) != 1:
            raise ValueError(
                f"rule {self.id!r} must define exactly one control "
                f"(jwt, rate_limit, ip_filter, require_headers); found {controls or 'none'}"
            )
        return self

    @property
    def control(self) -> str:
        for name in ("ip_filter", "require_headers", "jwt", "rate_limit"):
            if getattr(self, name) is not None:
                return name
        raise AssertionError("validated rule without a control")


class ClientIp(_Strict):
    source: Literal["peer", "x-forwarded-for"] = "peer"
    trusted_hops: int = Field(default=1, ge=1, le=10)
    """With ``x-forwarded-for``: how many proxies you control in front of this service."""


class Policy(_Strict):
    version: Literal[1] = 1
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
    protocol: Protocol
    public_paths: list[str] = Field(default_factory=lambda: list(DEFAULT_PUBLIC_PATHS))
    max_body_bytes: int = Field(default=1_048_576, ge=1024, le=64 * 1_048_576)
    client_ip: ClientIp = Field(default_factory=ClientIp)
    rules: list[Rule]

    @model_validator(mode="after")
    def _unique_ids(self) -> Policy:
        seen: set[str] = set()
        for rule in self.rules:
            if rule.id in seen:
                raise ValueError(f"duplicate rule id: {rule.id!r}")
            seen.add(rule.id)
        return self

    @classmethod
    def from_yaml(cls, text: str) -> Policy:
        data = yaml.safe_load(text)
        if not isinstance(data, dict):
            raise ValueError("policy document must be a YAML mapping")
        return cls.model_validate(data)

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        return cls.from_yaml(Path(path).read_text(encoding="utf-8"))

    def to_yaml(self) -> str:
        data = self.model_dump(mode="json", exclude_none=True, exclude_defaults=False)
        return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
