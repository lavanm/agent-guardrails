"""Azure API Management policy XML importer.

Translates the ``<inbound>`` section of an APIM policy document (API, product, or
operation scope) into guardrail rules. APIM exposes API operations as MCP tools, so
operation-level limits become tool-scoped rules.

Policy expressions (``@(...)``) cannot be evaluated outside APIM; elements that depend
on them are reported as unsupported unless a well-known pattern is recognized.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from typing import Any
from xml.etree.ElementTree import Element

from defusedxml import ElementTree as SafeET

from ..policy import Protocol
from .findings import Builder, FindingStatus, ImportResult

_HEADER_KEY = re.compile(r"""Headers\.GetValueOrDefault\(\s*"([!#$%&'*+\-.^_`|~0-9A-Za-z]+)"\s*[,)]""")
_NAMED_VALUE = re.compile(r"\{\{[^}]+\}\}")


def import_apim(
    text: str,
    *,
    name: str = "apim-import",
    protocol: Protocol = "mcp",
    tool: str | None = None,
) -> ImportResult:
    """Import APIM policy XML.

    ``tool``: set when the XML comes from an operation-scope policy, so every rule is
    limited to that MCP tool.
    """
    root = SafeET.fromstring(text)
    b = Builder(name=name, protocol=protocol)
    match: dict[str, Any] = {"tools": [tool]} if tool else {}

    sections = {child.tag: child for child in root} if root.tag == "policies" else {root.tag: root}
    if root.tag not in ("policies", "inbound"):
        raise ValueError("expected an APIM <policies> document or an <inbound> section")

    inbound = sections.get("inbound")
    if inbound is None:
        b.finding("policies", FindingStatus.MANUAL, "no <inbound> section; nothing to enforce")
    else:
        _Translator(b, match).inbound(inbound)

    for section in ("backend", "outbound", "on-error"):
        element = sections.get(section)
        if element is None:
            continue
        counts: dict[str, int] = {}
        for child in element:
            counts[child.tag] = counts.get(child.tag, 0) + 1
            if child.tag == "base":
                continue
            b.finding(
                f"{section}/{child.tag}[{counts[child.tag]}]",
                FindingStatus.UNSUPPORTED,
                f"<{section}> policies are not guardrail controls and are not translated",
            )
    return b.build()


class _Translator:
    def __init__(self, builder: Builder, match: dict[str, Any]) -> None:
        self.b = builder
        self.match = match

    def inbound(self, inbound: Element) -> None:
        counts: dict[str, int] = {}
        for child in inbound:
            counts[child.tag] = counts.get(child.tag, 0) + 1
            path = f"inbound/{child.tag}[{counts[child.tag]}]"
            handler = getattr(self, "_" + child.tag.replace("-", "_"), None)
            if handler is None:
                self.b.finding(path, FindingStatus.UNSUPPORTED, f"<{child.tag}> is not a guardrail control")
                continue
            handler(child, path)

    # -- elements ---------------------------------------------------------------

    def _base(self, _el: Element, path: str) -> None:
        self.b.finding(
            path,
            FindingStatus.MANUAL,
            "<base/> inherits policies from the parent scope (product, API, or global); "
            "export and import those documents too",
        )

    def _rate_limit(self, el: Element, path: str) -> None:
        if self._uses_expressions(el, path):
            return
        calls, period = el.get("calls"), el.get("renewal-period")
        if calls and period:
            self.b.add_rule(
                "rate-limit",
                {
                    "match": self.match,
                    "rate_limit": {"requests": int(calls), "per_seconds": float(period), "key": "principal"},
                },
            )
            self.b.finding(
                path,
                FindingStatus.APPROXIMATE,
                "APIM counts per subscription; the guardrail counts per authenticated JWT subject "
                "(or per client address when the caller is anonymous)",
            )
        for api_index, api in enumerate(el.findall("api"), start=1):
            for op_index, op in enumerate(api.findall("operation"), start=1):
                op_path = f"{path}/api[{api_index}]/operation[{op_index}]"
                op_name = op.get("name") or op.get("id")
                op_calls, op_period = op.get("calls"), op.get("renewal-period")
                if not (op_name and op_calls and op_period):
                    self.b.finding(
                        op_path, FindingStatus.UNSUPPORTED, "operation limit needs name, calls, and renewal-period"
                    )
                    continue
                self.b.add_rule(
                    f"rate-limit-{op_name}",
                    {
                        "match": {"tools": [op_name]},
                        "rate_limit": {"requests": int(op_calls), "per_seconds": float(op_period), "key": "principal"},
                    },
                )
                self.b.finding(
                    op_path,
                    FindingStatus.APPROXIMATE,
                    f"scoped to MCP tool {op_name!r}; this assumes the tool name equals the APIM operation name",
                )
            api_calls, api_period = api.get("calls"), api.get("renewal-period")
            if api_calls and api_period:
                self.b.finding(
                    f"{path}/api[{api_index}]",
                    FindingStatus.UNSUPPORTED,
                    "API-level limits inside <rate-limit> apply across APIs; import that API's policy instead",
                )

    def _rate_limit_by_key(self, el: Element, path: str) -> None:
        self._keyed_limit(el, path, "rate-limit-by-key")

    def _quota(self, el: Element, path: str) -> None:
        if self._uses_expressions(el, path):
            return
        calls, period = el.get("calls"), el.get("renewal-period")
        if el.get("bandwidth"):
            self.b.finding(path, FindingStatus.UNSUPPORTED, "bandwidth quotas (kilobytes) are not supported")
        if not (calls and period):
            if not el.get("bandwidth"):
                self.b.finding(path, FindingStatus.UNSUPPORTED, "quota needs calls and renewal-period")
            return
        self.b.add_rule(
            "quota",
            {
                "match": self.match,
                "rate_limit": {"requests": int(calls), "per_seconds": float(period), "key": "principal"},
            },
        )
        self.b.finding(
            path,
            FindingStatus.APPROXIMATE,
            "APIM quotas are per subscription and usually long-lived; the guardrail uses a fixed "
            "window per JWT subject. Use the Redis limiter so the count survives restarts.",
        )

    def _quota_by_key(self, el: Element, path: str) -> None:
        if el.get("bandwidth"):
            self.b.finding(path, FindingStatus.UNSUPPORTED, "bandwidth quotas (kilobytes) are not supported")
        if el.get("calls"):
            self._keyed_limit(el, path, "quota-by-key")

    def _keyed_limit(self, el: Element, path: str, base_id: str) -> None:
        calls, period, counter = el.get("calls"), el.get("renewal-period"), el.get("counter-key", "")
        if el.get("increment-condition") or el.get("increment-count"):
            self.b.finding(
                path, FindingStatus.UNSUPPORTED, "increment-condition/increment-count expressions are not supported"
            )
            return
        if not (calls and period and counter):
            self.b.finding(path, FindingStatus.UNSUPPORTED, "needs calls, renewal-period, and counter-key")
            return
        key, status, note = _counter_key(counter)
        if key is None:
            self.b.finding(
                path, FindingStatus.UNSUPPORTED, f"counter-key expression {counter!r} has no guardrail equivalent"
            )
            return
        self.b.add_rule(
            base_id,
            {"match": self.match, "rate_limit": {"requests": int(calls), "per_seconds": float(period), "key": key}},
        )
        self.b.finding(path, status, note)

    def _ip_filter(self, el: Element, path: str) -> None:
        action = el.get("action", "")
        if action not in ("allow", "forbid"):
            self.b.finding(path, FindingStatus.UNSUPPORTED, f"unknown ip-filter action {action!r}")
            return
        networks: list[str] = []
        try:
            for address in el.findall("address"):
                networks.append(str(ipaddress.ip_network((address.text or "").strip(), strict=False)))
            for rng in el.findall("address-range"):
                first = ipaddress.ip_address(rng.get("from", ""))
                last = ipaddress.ip_address(rng.get("to", ""))
                networks.extend(str(n) for n in ipaddress.summarize_address_range(first, last))
        except (ValueError, TypeError) as exc:
            self.b.finding(path, FindingStatus.UNSUPPORTED, f"invalid address: {exc}")
            return
        if not networks:
            self.b.finding(path, FindingStatus.UNSUPPORTED, "ip-filter has no addresses")
            return
        side = "allow" if action == "allow" else "deny"
        self.b.add_rule(f"ip-{side}", {"match": self.match, "ip_filter": {side: networks}})
        self.b.finding(path, FindingStatus.EXACT, "uses the connecting peer address, as APIM does")

    def _check_header(self, el: Element, path: str) -> None:
        if self._uses_expressions(el, path):
            return
        header = el.get("name")
        if not header:
            self.b.finding(path, FindingStatus.UNSUPPORTED, "check-header has no name")
            return
        values = [(v.text or "") for v in el.findall("value")]
        self.b.add_rule(f"header-{header}", {"match": self.match, "require_headers": {header: values}})
        if el.get("ignore-case", "false").lower() == "true" and values:
            self.b.finding(path, FindingStatus.APPROXIMATE, "the guardrail compares header values case-sensitively")
        else:
            self.b.finding(path, FindingStatus.EXACT, "header check translated")

    def _validate_jwt(self, el: Element, path: str) -> None:
        if el.get("query-parameter-name") or el.get("token-value"):
            self.b.finding(path, FindingStatus.UNSUPPORTED, "only tokens from a request header are supported")
            return
        findings_before = len(self.b.findings)
        jwt: dict[str, Any] = {"header": el.get("header-name", "Authorization")}
        jwt["scheme"] = el.get("require-scheme") or None
        if jwt["header"].lower() == "authorization" and not jwt["scheme"]:
            jwt["scheme"] = "Bearer"
        jwt["require"] = ["exp"] if el.get("require-expiration-time", "true").lower() == "true" else []
        if el.get("require-signed-tokens", "true").lower() != "true":
            self.b.finding(path, FindingStatus.APPROXIMATE, "unsigned tokens are always rejected by the guardrail")
        skew = el.get("clock-skew")
        if skew and skew.isdigit():
            jwt["leeway_seconds"] = min(int(skew), 300)

        if not self._jwt_keys(el, path, jwt):
            return
        jwt["audiences"] = [(a.text or "").strip() for a in el.findall("audiences/audience")]
        jwt["issuers"] = [(i.text or "").strip() for i in el.findall("issuers/issuer")]
        self._required_claims(el, path, jwt)
        if el.find("decryption-keys") is not None:
            self.b.finding(path, FindingStatus.UNSUPPORTED, "encrypted tokens (JWE) are not supported")
        if any(_NAMED_VALUE.search(v) for v in jwt["audiences"] + jwt["issuers"]):
            self.b.finding(
                path, FindingStatus.MANUAL, "replace {{named-value}} references in audiences/issuers with real values"
            )
        self.b.add_rule("validate-jwt", {"match": self.match, "jwt": _compact(jwt)})
        if el.get("failed-validation-httpcode", "401") != "401":
            self.b.finding(
                path,
                FindingStatus.APPROXIMATE,
                "the guardrail answers 401 for invalid tokens and 403 for missing claims",
            )
        if len(self.b.findings) == findings_before:
            self.b.finding(path, FindingStatus.EXACT, "validate-jwt translated")

    def _jwt_keys(self, el: Element, path: str, jwt: dict[str, Any]) -> bool:
        openid = [o.get("url", "") for o in el.findall("openid-config")]
        keys = el.findall("issuer-signing-keys/key")
        if openid:
            if len(openid) > 1:
                self.b.finding(path, FindingStatus.UNSUPPORTED, "only the first <openid-config> is used")
            if _NAMED_VALUE.search(openid[0]):
                self.b.finding(path, FindingStatus.MANUAL, "replace the {{named-value}} in openid-config url")
            jwt["openid_config_url"] = openid[0]
            jwt["algorithms"] = ["RS256"]
            self.b.finding(
                path,
                FindingStatus.APPROXIMATE,
                "algorithms set to RS256; add others if your identity provider uses them",
            )
            if keys:
                self.b.finding(
                    path, FindingStatus.UNSUPPORTED, "<issuer-signing-keys> next to <openid-config> are ignored"
                )
            return True
        if not keys:
            self.b.finding(path, FindingStatus.UNSUPPORTED, "validate-jwt without openid-config or issuer-signing-keys")
            return False
        public_keys: list[str] = []
        symmetric = False
        for key in keys:
            if key.get("n") and key.get("e"):
                public_keys.append(_rsa_pem(key.get("n", ""), key.get("e", "")))
            elif key.get("certificate-id"):
                self.b.finding(
                    path,
                    FindingStatus.MANUAL,
                    f"certificate {key.get('certificate-id')!r}: export its public key and add it to public_keys",
                )
            elif (key.text or "").strip():
                symmetric = True
        if symmetric and public_keys:
            self.b.finding(
                path,
                FindingStatus.UNSUPPORTED,
                "mixing symmetric and RSA keys is refused (algorithm confusion); only RSA keys were kept",
            )
            symmetric = False
        if symmetric:
            jwt["hmac_secret_env"] = "GATEWAY_GUARDRAILS_JWT_SECRET"  # noqa: S105 - env var name, not a secret
            jwt["algorithms"] = ["HS256"]
            self.b.finding(
                path,
                FindingStatus.MANUAL,
                "symmetric signing key was not copied: set GATEWAY_GUARDRAILS_JWT_SECRET to the decoded key "
                "and adjust algorithms if it is not HS256",
            )
            return True
        if public_keys:
            jwt["public_keys"] = public_keys
            jwt["algorithms"] = ["RS256"]
            return True
        return False

    def _required_claims(self, el: Element, path: str, jwt: dict[str, Any]) -> None:
        claims: dict[str, Any] = {}
        for index, claim in enumerate(el.findall("required-claims/claim"), start=1):
            claim_path = f"{path}/required-claims/claim[{index}]"
            claim_name = claim.get("name")
            if not claim_name:
                continue
            values = [(v.text or "").strip() for v in claim.findall("value")]
            separator = claim.get("separator")
            if separator and separator != " ":
                self.b.finding(
                    claim_path,
                    FindingStatus.APPROXIMATE,
                    "custom separators are not supported; values must be separate array items",
                )
            if not values:
                jwt.setdefault("require", []).append(claim_name)
            elif claim.get("match", "all") == "any" and len(values) > 1:
                self.b.finding(
                    claim_path,
                    FindingStatus.UNSUPPORTED,
                    f"match='any' over several values for {claim_name!r} cannot be expressed; claim not enforced",
                )
            else:
                claims[claim_name] = values[0] if len(values) == 1 else values
        if claims:
            jwt["required_claims"] = claims

    def _validate_azure_ad_token(self, el: Element, path: str) -> None:
        tenant = el.get("tenant-id", "")
        if not tenant or tenant.startswith("@"):
            self.b.finding(path, FindingStatus.UNSUPPORTED, "validate-azure-ad-token needs a literal tenant-id")
            return
        if _NAMED_VALUE.search(tenant):
            self.b.finding(path, FindingStatus.MANUAL, "replace the {{named-value}} tenant-id with the tenant GUID")
        audiences = [(a.text or "").strip() for a in el.findall("audiences/audience")]
        audiences += [(a.text or "").strip() for a in el.findall("backend-application-ids/application-id")]
        jwt: dict[str, Any] = {
            "header": el.get("header-name", "Authorization"),
            "scheme": "Bearer",
            "openid_config_url": f"https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration",
            "algorithms": ["RS256"],
            "issuers": [f"https://login.microsoftonline.com/{tenant}/v2.0", f"https://sts.windows.net/{tenant}/"],
            "audiences": audiences,
        }
        self._required_claims(el, path, jwt)
        if el.find("client-application-ids") is not None:
            self.b.finding(
                path,
                FindingStatus.MANUAL,
                "client-application-ids: add a required_claims entry on azp (v2 tokens) or appid (v1 tokens)",
            )
        self.b.add_rule("validate-azure-ad-token", {"match": self.match, "jwt": _compact(jwt)})
        self.b.finding(path, FindingStatus.APPROXIMATE, "accepts v1 and v2 Microsoft Entra ID issuers for the tenant")

    # -- helpers ------------------------------------------------------------------

    def _uses_expressions(self, el: Element, path: str) -> bool:
        if any(value.strip().startswith("@") for value in el.attrib.values()):
            self.b.finding(
                path, FindingStatus.UNSUPPORTED, "policy expressions (@...) cannot be evaluated outside APIM"
            )
            return True
        return False


def _counter_key(expression: str) -> tuple[str | None, FindingStatus, str]:
    if "context.Request.IpAddress" in expression:
        return "ip", FindingStatus.EXACT, "counted per client address"
    header = _HEADER_KEY.search(expression)
    if header:
        return f"header:{header.group(1)}", FindingStatus.EXACT, f"counted per {header.group(1)} header value"
    if "AsJwt()" in expression and "Subject" in expression:
        return "principal", FindingStatus.EXACT, "counted per JWT subject"
    if "Subscription" in expression:
        return "principal", FindingStatus.APPROXIMATE, "APIM subscription replaced by the JWT subject"
    return None, FindingStatus.UNSUPPORTED, ""


def _rsa_pem(n: str, e: str) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

    def b64(value: str) -> int:
        padded = value + "=" * (-len(value) % 4)
        return int.from_bytes(base64.urlsafe_b64decode(padded.replace("+", "-").replace("/", "_")), "big")

    key = RSAPublicNumbers(b64(e), b64(n)).public_key()
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def _compact(jwt: dict[str, Any]) -> dict[str, Any]:
    """Drop empty optional fields, but keep ``scheme`` and ``require`` even when empty:
    an empty ``require`` deliberately turns off the default ``exp`` requirement."""
    kept = {"scheme", "require"}
    return {k: v for k, v in jwt.items() if k in kept or v not in (None, [], {})}
