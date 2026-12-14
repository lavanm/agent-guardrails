"""MuleSoft Flex Gateway (Local Mode) declarative configuration importer.

Reads ``ApiInstance`` and ``PolicyBinding`` resources (``gateway.mulesoft.com/v1alpha1``)
or a bare list of ``policyRef``/``config`` entries, and translates the policies that
have a guardrail equivalent. DataWeave expressions are only translated when they match
a well-known pattern such as ``#[attributes.headers['x-api-key']]``.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from typing import Any

import yaml

from ..policy import Protocol
from .findings import Builder, FindingStatus, ImportResult

_HEADER_EXPR = re.compile(r"""^#\[\s*attributes\.headers\[\s*['"]([!#$%&*+\-.^_`|~0-9A-Za-z]+)['"]\s*\]\s*\]$""")
_DATAWEAVE = re.compile(r"^#\[.*\]$", re.DOTALL)

_NOT_CONTROLS = {
    "http-basic-authentication-flex": (
        FindingStatus.MANUAL,
        "basic authentication is not translated; issue JWTs to these clients and add a jwt rule",
    ),
    "client-id-enforcement-flex": (
        FindingStatus.MANUAL,
        "client ID enforcement relies on Anypoint client applications; require a client claim "
        "(for example azp or client_id) in a jwt rule instead",
    ),
    "rate-limiting-sla-based-flex": (
        FindingStatus.UNSUPPORTED,
        "SLA tiers depend on Anypoint contracts; express each tier as a principal-keyed rate_limit",
    ),
}

_JWT_KNOWN_KEYS = {
    "jwtOrigin",
    "jwtExpression",
    "signingMethod",
    "signingKeyLength",
    "jwtKeyOrigin",
    "textKey",
    "jwksUrl",
    "jwksServiceTimeToLive",
    "jwksServiceConnectionTimeout",
    "skipClientIdValidation",
    "clientIdExpression",
    "validateAudClaim",
    "mandatoryAudClaim",
    "supportedAudiences",
    "mandatoryExpClaim",
    "mandatoryNbfClaim",
    "validateCustomClaim",
    "mandatoryCustomClaims",
    "nonMandatoryCustomClaims",
}


def import_mulesoft(text: str, *, name: str = "mulesoft-import", protocol: Protocol = "mcp") -> ImportResult:
    b = Builder(name=name, protocol=protocol)
    translator = _Translator(b)
    found = False
    for path, policy in _policies(list(yaml.safe_load_all(text)), b):
        found = True
        translator.policy(policy, path)
    if not found:
        b.finding("$", FindingStatus.MANUAL, "no Flex Gateway policies found in the document")
    return b.build()


def _policies(documents: list[Any], b: Builder) -> Iterator[tuple[str, dict[str, Any]]]:
    for doc_index, doc in enumerate(documents):
        base = f"doc[{doc_index}]"
        if doc is None:
            continue
        if isinstance(doc, list):
            for i, item in enumerate(doc):
                if isinstance(item, dict) and "policyRef" in item:
                    yield f"{base}[{i}]", item
            continue
        if not isinstance(doc, dict):
            continue
        kind = doc.get("kind")
        spec = doc.get("spec") or {}
        if kind == "ApiInstance":
            for i, item in enumerate(spec.get("policies") or []):
                yield f"{base}.spec.policies[{i}]", item
        elif kind == "PolicyBinding":
            yield f"{base}.spec", spec
        elif kind == "Configuration" and "sharedStorage" in spec:
            b.finding(
                f"{base}.spec.sharedStorage",
                FindingStatus.APPROXIMATE,
                "shared storage found: start the guardrail with --redis-url so replicas share rate limits",
            )
        elif kind not in ("Service", "Configuration"):
            b.finding(base, FindingStatus.UNSUPPORTED, f"resource kind {kind!r} is not translated")


class _Translator:
    def __init__(self, builder: Builder) -> None:
        self.b = builder

    def policy(self, policy: dict[str, Any], path: str) -> None:
        ref = policy.get("policyRef") or {}
        name = str(ref.get("name", ""))
        config = policy.get("config") or {}
        if policy.get("rules"):
            self.b.finding(
                f"{path}.rules",
                FindingStatus.APPROXIMATE,
                "path/method rules do not map to JSON-RPC calls; the control applies to every call (stricter)",
            )
        if name in _NOT_CONTROLS:
            status, message = _NOT_CONTROLS[name]
            self.b.finding(path, status, message)
            return
        if name == "rate-limiting-flex":
            self._rate_limiting(config, path)
        elif name == "jwt-validation-flex":
            self._jwt(config, path)
        elif name in ("ip-allowlist-flex", "ip-blocklist-flex"):
            self._ip(config, path, "allow" if name == "ip-allowlist-flex" else "deny")
        else:
            self.b.finding(
                path, FindingStatus.UNSUPPORTED, f"policy {name or '<unnamed>'!r} is not a guardrail control"
            )

    def _rate_limiting(self, config: dict[str, Any], path: str) -> None:
        limits = config.get("rateLimits") or []
        selector = config.get("keySelector")
        key, status, note = _key_selector(selector)
        if key is None:
            self.b.finding(
                f"{path}.config.keySelector",
                FindingStatus.UNSUPPORTED,
                f"keySelector {selector!r} has no guardrail equivalent; policy not translated",
            )
            return
        translated = 0
        for i, limit in enumerate(limits):
            requests = limit.get("maximumRequests")
            period_ms = limit.get("timePeriodInMilliseconds")
            if not isinstance(requests, int) or not isinstance(period_ms, int) or requests < 1 or period_ms < 1:
                self.b.finding(
                    f"{path}.config.rateLimits[{i}]",
                    FindingStatus.UNSUPPORTED,
                    "needs positive maximumRequests and timePeriodInMilliseconds",
                )
                continue
            self.b.add_rule(
                "rate-limit",
                {"rate_limit": {"requests": requests, "per_seconds": period_ms / 1000, "key": key}},
            )
            translated += 1
        if not translated:
            self.b.finding(f"{path}.config.rateLimits", FindingStatus.UNSUPPORTED, "no valid rate limits")
            return
        self.b.finding(path, status, note)
        if config.get("clusterizable", True):
            self.b.finding(
                f"{path}.config.clusterizable",
                FindingStatus.APPROXIMATE,
                "the quota is shared across replicas in MuleSoft; run the guardrail with --redis-url to match",
            )
        if config.get("exposeHeaders"):
            self.b.finding(
                f"{path}.config.exposeHeaders",
                FindingStatus.APPROXIMATE,
                "only Retry-After is returned, on 429 responses",
            )

    def _jwt(self, config: dict[str, Any], path: str) -> None:
        unknown = sorted(set(config) - _JWT_KNOWN_KEYS)
        if unknown:
            self.b.finding(
                f"{path}.config",
                FindingStatus.UNSUPPORTED,
                f"unrecognized jwt-validation settings: {', '.join(unknown)}",
            )
        jwt: dict[str, Any] = {"header": "authorization", "scheme": "Bearer"}
        if config.get("jwtOrigin") == "customExpression":
            match = _HEADER_EXPR.match(str(config.get("jwtExpression", "")))
            if not match:
                self.b.finding(
                    f"{path}.config.jwtExpression",
                    FindingStatus.UNSUPPORTED,
                    "only #[attributes.headers['name']] token locations are supported; policy not translated",
                )
                return
            jwt["header"], jwt["scheme"] = match.group(1), None

        method = str(config.get("signingMethod", "rsa")).lower()
        length = int(config.get("signingKeyLength", 256))
        if method == "none":
            self.b.finding(
                path, FindingStatus.UNSUPPORTED, "unsigned tokens are never accepted; configure a signing method"
            )
            return
        prefix = {"rsa": "RS", "es": "ES", "hmac": "HS"}.get(method)
        if prefix is None or length not in (256, 384, 512):
            self.b.finding(path, FindingStatus.UNSUPPORTED, f"unsupported signing method {method!r}/{length}")
            return
        jwt["algorithms"] = [f"{prefix}{length}"]

        origin = config.get("jwtKeyOrigin", "text")
        if method == "hmac":
            jwt["hmac_secret_env"] = "GATEWAY_GUARDRAILS_JWT_SECRET"  # noqa: S105 - env var name, not a secret
            self.b.finding(path, FindingStatus.MANUAL, "the HMAC key was not copied: set GATEWAY_GUARDRAILS_JWT_SECRET")
        elif origin == "jwks":
            if not config.get("jwksUrl"):
                self.b.finding(path, FindingStatus.UNSUPPORTED, "jwksUrl is missing; policy not translated")
                return
            jwt["jwks_url"] = config["jwksUrl"]
            ttl = config.get("jwksServiceTimeToLive")
            if isinstance(ttl, int) and ttl > 0:
                jwt["jwks_cache_seconds"] = ttl * 60
        else:
            text_key = str(config.get("textKey", "")).strip()
            if not text_key:
                self.b.finding(path, FindingStatus.UNSUPPORTED, "textKey is missing; policy not translated")
                return
            jwt["public_keys"] = [_pem(text_key)]

        if config.get("validateAudClaim"):
            audiences = config.get("supportedAudiences", "")
            items = audiences if isinstance(audiences, list) else str(audiences).split(",")
            jwt["audiences"] = [a.strip() for a in items if a.strip()]
            if not config.get("mandatoryAudClaim", False):
                self.b.finding(
                    f"{path}.config.mandatoryAudClaim",
                    FindingStatus.APPROXIMATE,
                    "tokens without an aud claim are rejected (stricter)",
                )
        require = []
        if config.get("mandatoryExpClaim", False):
            require.append("exp")
        if config.get("mandatoryNbfClaim", False):
            require.append("nbf")
        jwt["require"] = require
        if config.get("validateCustomClaim"):
            self._custom_claims(config, path, jwt)
        if not config.get("skipClientIdValidation", True):
            self.b.finding(
                f"{path}.config.skipClientIdValidation",
                FindingStatus.MANUAL,
                "client ID validation relies on Anypoint; require a client claim instead",
            )
        self.b.add_rule("jwt-validation", {"jwt": jwt})
        self.b.finding(path, FindingStatus.EXACT, "jwt-validation translated")

    def _custom_claims(self, config: dict[str, Any], path: str, jwt: dict[str, Any]) -> None:
        claims: dict[str, str] = {}
        for i, claim in enumerate(config.get("mandatoryCustomClaims") or []):
            key, value = claim.get("key"), claim.get("value")
            if not key or not isinstance(value, str) or _DATAWEAVE.match(value):
                self.b.finding(
                    f"{path}.config.mandatoryCustomClaims[{i}]",
                    FindingStatus.UNSUPPORTED,
                    "only literal claim values are supported; claim not enforced",
                )
                continue
            claims[str(key)] = value
        if claims:
            jwt["required_claims"] = claims
        if config.get("nonMandatoryCustomClaims"):
            self.b.finding(
                f"{path}.config.nonMandatoryCustomClaims",
                FindingStatus.UNSUPPORTED,
                "optional claim checks are not supported",
            )

    def _ip(self, config: dict[str, Any], path: str, side: str) -> None:
        networks: list[str] = []
        for i, raw in enumerate(config.get("ips") or []):
            try:
                networks.append(str(_flex_network(str(raw))))
            except ValueError:
                self.b.finding(f"{path}.config.ips[{i}]", FindingStatus.UNSUPPORTED, f"invalid address {raw!r}")
        if not networks:
            self.b.finding(path, FindingStatus.UNSUPPORTED, "no valid addresses; policy not translated")
            return
        expression = str(config.get("ipExpression", "#[attributes.headers['x-forwarded-for']]")).replace(" ", "")
        if expression in ("#[attributes.headers['x-forwarded-for']]", '#[attributes.headers["x-forwarded-for"]]'):
            self._set_client_ip({"source": "x-forwarded-for", "trusted_hops": 1}, path)
            self.b.finding(
                path,
                FindingStatus.APPROXIMATE,
                "reads the address added by your closest proxy to X-Forwarded-For; set "
                "client_ip.trusted_hops to the number of proxies you operate",
            )
        elif expression == "#[attributes.remoteAddress]":
            self._set_client_ip({"source": "peer"}, path)
            self.b.finding(path, FindingStatus.EXACT, "uses the connecting peer address")
        else:
            self.b.finding(
                f"{path}.config.ipExpression",
                FindingStatus.UNSUPPORTED,
                f"ipExpression {expression!r} is not supported; policy not translated",
            )
            return
        self.b.add_rule(f"ip-{side}", {"ip_filter": {side: networks}})

    def _set_client_ip(self, value: dict[str, Any], path: str) -> None:
        if self.b.client_ip and self.b.client_ip.get("source") != value.get("source"):
            self.b.finding(
                path,
                FindingStatus.MANUAL,
                "IP policies disagree on where the client address comes from; review client_ip",
            )
            return
        self.b.client_ip = value


def _key_selector(selector: Any) -> tuple[str | None, FindingStatus, str]:
    if selector in (None, ""):
        return "global", FindingStatus.EXACT, "one shared budget, as in MuleSoft without keySelector"
    expression = str(selector).replace(" ", "")
    header = _HEADER_EXPR.match(expression)
    if header:
        return f"header:{header.group(1)}", FindingStatus.EXACT, f"one budget per {header.group(1)} header value"
    if expression == "#[attributes.method]":
        return (
            "method",
            FindingStatus.APPROXIMATE,
            "MCP and A2A always use HTTP POST; budgets are per JSON-RPC method instead",
        )
    if expression == "#[attributes.remoteAddress]":
        return (
            "ip",
            FindingStatus.APPROXIMATE,
            "one budget per client address (MuleSoft's remoteAddress includes the port)",
        )
    return None, FindingStatus.UNSUPPORTED, ""


def _flex_network(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Parse Flex Gateway address forms, including partial octets like ``192.168.2``."""
    value = raw.strip()
    if ":" in value or "/" in value:
        return ipaddress.ip_network(value, strict=False)
    octets = value.split(".")
    if not 1 <= len(octets) <= 4 or not all(o.isdigit() and int(o) <= 255 for o in octets):
        raise ValueError(raw)
    padded = octets + ["0"] * (4 - len(octets))
    return ipaddress.ip_network(f"{'.'.join(padded)}/{8 * len(octets)}", strict=False)


def _pem(key: str) -> str:
    if "BEGIN" in key:
        return key.strip() + "\n"
    body = "".join(key.split())
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"
