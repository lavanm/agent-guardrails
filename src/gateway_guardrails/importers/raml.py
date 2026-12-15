"""MuleSoft RAML 1.0 API specification importer.

MuleSoft APIs declare who may call what in their RAML specification: security schemes
(OAuth 2.0, client-ID headers), ``securedBy`` at the API or method level (with OAuth
scopes per method), and traits such as ``client-id-required``. When those APIs are exposed
to agents as MCP tools (one tool per resource and method), the same declarations become
per-tool guardrails.

What a RAML document cannot say (the identity provider's issuer and signing keys, the
actual rate-limit numbers configured in API Manager) is reported as a ``manual`` finding.
``!include`` references are never followed: importing a policy must not read arbitrary files.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

import yaml

from ..policy import Protocol
from .findings import Builder, FindingStatus, ImportResult

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
PLACEHOLDER_OPENID = "https://REPLACE-WITH-YOUR-IDP/.well-known/openid-configuration"
_CLIENT_ID_TRAITS = {"client-id-required", "client_id_required", "clientidrequired", "client-id-enforcement"}
_RATE_LIMIT_TRAITS = {"rate-limited", "rate_limited", "ratelimited", "throttled", "rate-limiting"}


class _Tagged:
    """Stands in for a RAML-specific tag (``!include``, ``!!null`` variants) without resolving it."""

    def __init__(self, tag: str, value: Any) -> None:
        self.tag = tag
        self.value = value


class _RamlLoader(yaml.SafeLoader):
    pass


def _tagged(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> _Tagged:
    if isinstance(node, yaml.ScalarNode):
        value: Any = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node)
    else:
        value = loader.construct_mapping(node)  # type: ignore[arg-type]
    return _Tagged(suffix, value)


_RamlLoader.add_multi_constructor("!", _tagged)


def tool_name(method: str, path: str) -> str:
    """Default MCP tool name for a RAML method: ``post /orders/{orderId}/items`` -> ``post_orders_orderid_items``."""
    parts = [re.sub(r"[^a-z0-9]+", "_", p.strip("{}").lower()).strip("_") for p in path.split("/") if p]
    return "_".join([method.lower(), *[p for p in parts if p]]) or method.lower()


def import_raml(
    text: str,
    *,
    name: str = "raml-import",
    protocol: Protocol = "mcp",
    openid_config_url: str | None = None,
    issuers: list[str] | None = None,
    audiences: list[str] | None = None,
    tool_map: Mapping[str, str] | None = None,
) -> ImportResult:
    """Import a RAML 1.0 specification.

    ``openid_config_url`` / ``issuers`` / ``audiences``: your identity provider, which RAML does
    not record. Without ``openid_config_url`` the policy uses a placeholder that fails closed.

    ``tool_map``: ``"METHOD /path" -> tool name`` overrides, for MCP servers that name tools
    differently from the default ``<method>_<path>`` convention.
    """
    if not text.lstrip().startswith("#%RAML 1.0"):
        raise ValueError("expected a RAML 1.0 document (first line '#%RAML 1.0')")
    document = yaml.load(text, Loader=_RamlLoader)  # noqa: S506 - SafeLoader subclass; tags become inert objects
    if not isinstance(document, dict):
        raise ValueError("RAML document must be a mapping")
    b = Builder(name=name, protocol=protocol)
    _Importer(b, document, openid_config_url, issuers or [], audiences or [], dict(tool_map or {})).run()
    return b.build()


class _Importer:
    def __init__(
        self,
        builder: Builder,
        document: dict[str, Any],
        openid_config_url: str | None,
        issuers: list[str],
        audiences: list[str],
        tool_map: dict[str, str],
    ) -> None:
        self.b = builder
        self.doc = document
        self.openid = openid_config_url
        self.issuers = issuers
        self.audiences = audiences
        self.tool_map = {self._map_key(k): v for k, v in tool_map.items()}
        self.used_map: set[str] = set()
        self.schemes: dict[str, dict[str, Any]] = {}
        self.methods: list[tuple[str, str, dict[str, Any]]] = []
        self.client_id_tools: list[str] = []
        self.client_id_headers: set[str] = set()

    @staticmethod
    def _map_key(key: str) -> str:
        method, _, path = key.strip().partition(" ")
        return f"{method.upper()} {path.strip()}"

    def run(self) -> None:
        self._report_includes(self.doc, "$")
        self._load_schemes()
        self._collect_methods(self.doc, "", "$")
        if not self.methods:
            self.b.finding("$", FindingStatus.MANUAL, "no resources or methods found")
            return
        self._oauth()
        self._client_id()
        self._traits()
        for key in sorted(set(self.tool_map) - self.used_map):
            self.b.finding(
                f"tool_map[{key}]", FindingStatus.MANUAL, "this mapping matches no method in the specification"
            )

    # -- discovery -------------------------------------------------------------------------

    def _report_includes(self, value: Any, path: str) -> None:
        if isinstance(value, _Tagged):
            if value.tag == "include":
                self.b.finding(
                    path,
                    FindingStatus.MANUAL,
                    f"!include {value.value} was not followed; inline it if it declares security",
                )
            return
        if isinstance(value, dict):
            for key, item in value.items():
                self._report_includes(item, f"{path}.{key}")
        elif isinstance(value, list):
            for index, item in enumerate(value):
                self._report_includes(item, f"{path}[{index}]")

    def _load_schemes(self) -> None:
        raw = self.doc.get("securitySchemes") or {}
        if not isinstance(raw, dict):
            return
        for scheme_name, scheme in raw.items():
            if isinstance(scheme, dict):
                self.schemes[str(scheme_name)] = scheme

    def _collect_methods(self, node: dict[str, Any], prefix: str, path: str) -> None:
        for key, value in node.items():
            if not isinstance(key, str) or not key.startswith("/") or not isinstance(value, dict):
                continue
            resource = prefix + key
            for method in HTTP_METHODS:
                if method in value:
                    body = value[method] if isinstance(value[method], dict) else {}
                    inherited = {"securedBy": value.get("securedBy"), "is": value.get("is")}
                    self.methods.append(
                        (method, resource, {**{k: v for k, v in inherited.items() if v is not None}, **body})
                    )
            self._collect_methods(value, resource, f"{path}{key}")

    def _tool(self, method: str, resource: str) -> str:
        key = f"{method.upper()} {resource}"
        if key in self.tool_map:
            self.used_map.add(key)
            return self.tool_map[key]
        return tool_name(method, resource)

    @staticmethod
    def _secured_by(value: Any) -> list[tuple[str | None, dict[str, Any]]]:
        """Normalize ``securedBy`` entries to ``(scheme name or None, parameters)``."""
        if value is None:
            return []
        entries = value if isinstance(value, list) else [value]
        result: list[tuple[str | None, dict[str, Any]]] = []
        for entry in entries:
            if entry is None or (isinstance(entry, str) and entry.lower() == "null"):
                result.append((None, {}))
            elif isinstance(entry, str):
                result.append((entry, {}))
            elif isinstance(entry, dict) and len(entry) == 1:
                scheme, params = next(iter(entry.items()))
                result.append((str(scheme), params if isinstance(params, dict) else {}))
        return result

    def _effective(self, details: dict[str, Any]) -> list[tuple[str | None, dict[str, Any]]]:
        own = self._secured_by(details.get("securedBy"))
        return own if own else self._secured_by(self.doc.get("securedBy"))

    def _scheme_type(self, scheme: str | None) -> str:
        if scheme is None:
            return "none"
        return str(self.schemes.get(scheme, {}).get("type", "unknown"))

    # -- OAuth 2.0 -> jwt rules ------------------------------------------------------------

    def _jwt(self, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        jwt: dict[str, Any] = {
            "openid_config_url": self.openid or PLACEHOLDER_OPENID,
            "algorithms": ["RS256"],
            "issuers": self.issuers,
            "audiences": self.audiences,
        }
        jwt.update(extra or {})
        return {k: v for k, v in jwt.items() if v not in ([], None)}

    def _oauth(self) -> None:
        oauth_schemes = {
            n for n, s in self.schemes.items() if str(s.get("type", "")).lower() in ("oauth 2.0", "oauth2", "oauth 2")
        }
        for scheme_name, scheme in self.schemes.items():
            kind = str(scheme.get("type", "")).lower()
            if scheme_name in oauth_schemes or kind in ("pass through", "x-client-id"):
                continue
            if kind == "basic authentication":
                self.b.finding(
                    f"securitySchemes.{scheme_name}",
                    FindingStatus.MANUAL,
                    "basic authentication is not translated; issue tokens to these clients instead",
                )
            elif kind.startswith("x-") or kind in ("oauth 1.0", "digest authentication"):
                self._maybe_client_id_scheme(scheme_name, scheme)
        if not oauth_schemes:
            return

        protected: list[str] = []
        scoped: dict[tuple[str, ...], list[str]] = {}
        optional: list[str] = []
        for method, resource, details in self.methods:
            entries = self._effective(details)
            oauth = [(s, p) for s, p in entries if s in oauth_schemes]
            if not oauth:
                continue
            tool = self._tool(method, resource)
            if any(s is None for s, _ in entries):
                optional.append(tool)
            protected.append(tool)
            scopes = tuple(sorted({str(x) for _, p in oauth for x in (p.get("scopes") or [])}))
            if scopes:
                scoped.setdefault(scopes, []).append(tool)

        if not protected:
            return
        all_oauth = len(protected) == len(self.methods)
        match = {} if all_oauth else {"tools": sorted(protected)}
        self.b.add_rule("oauth2", {"match": match, "jwt": self._jwt()})
        scope_note = f"{len(protected)} of {len(self.methods)} methods require OAuth 2.0"
        self.b.finding(
            "securedBy",
            FindingStatus.EXACT if all_oauth else FindingStatus.APPROXIMATE,
            scope_note + ("" if all_oauth else "; unsecured methods stay open"),
        )
        if self.openid is None:
            self.b.finding(
                "securitySchemes",
                FindingStatus.MANUAL,
                "RAML does not name the identity provider: set openid_config_url (and issuers/audiences). "
                "Until then the placeholder makes every OAuth-protected call fail closed.",
            )
        if optional:
            self.b.finding(
                "securedBy",
                FindingStatus.APPROXIMATE,
                "methods that also allow anonymous access (securedBy null) now require a token: "
                + ", ".join(sorted(optional)),
            )
        for scopes, tools in sorted(scoped.items()):
            value: str | list[str] = scopes[0] if len(scopes) == 1 else list(scopes)
            rule_id = self.b.add_rule(
                f"scope-{'-'.join(scopes)}",
                {"match": {"tools": sorted(tools)}, "jwt": self._jwt({"required_claims": {"scope": value}})},
            )
            status = FindingStatus.EXACT if len(scopes) == 1 else FindingStatus.APPROXIMATE
            note = (
                ""
                if len(scopes) == 1
                else " (RAML lists several scopes; the guardrail requires all of them, which is stricter)"
            )
            self.b.finding(
                f"securedBy[{rule_id}]",
                status,
                f"scope {', '.join(scopes)} required for {', '.join(sorted(tools))}{note}",
            )
        if not self.tool_map:
            self.b.finding(
                "tools",
                FindingStatus.APPROXIMATE,
                "tool names follow the <method>_<path> convention (e.g. post_orders); "
                "pass a tool map if your MCP server names them differently",
            )

    # -- client ID enforcement -> require_headers -----------------------------------------------

    def _maybe_client_id_scheme(self, scheme_name: str, scheme: dict[str, Any]) -> None:
        headers = {str(h).lower() for h in ((scheme.get("describedBy") or {}).get("headers") or {})}
        if {"client_id", "client_secret"} & headers or "client" in scheme_name.lower():
            self.client_id_headers |= headers or {"client_id", "client_secret"}
        else:
            self.b.finding(
                f"securitySchemes.{scheme_name}",
                FindingStatus.UNSUPPORTED,
                f"custom scheme type {scheme.get('type')!r} is not translated",
            )

    def _client_id(self) -> None:
        for scheme_name, scheme in self.schemes.items():
            if str(scheme.get("type", "")).lower() == "pass through":
                self._maybe_client_id_scheme(scheme_name, scheme)
        client_schemes = {
            n
            for n, s in self.schemes.items()
            if str(s.get("type", "")).lower() == "pass through" or str(s.get("type", "")).lower().startswith("x-")
        }
        for method, resource, details in self.methods:
            via_scheme = any(s in client_schemes for s, _ in self._effective(details))
            traits = {str(t).lower() for t in _trait_names(details.get("is"))}
            if via_scheme or traits & _CLIENT_ID_TRAITS:
                self.client_id_tools.append(self._tool(method, resource))
        if not self.client_id_tools:
            return
        headers = sorted(self.client_id_headers or {"client_id", "client_secret"})
        all_methods = len(self.client_id_tools) == len(self.methods)
        self.b.add_rule(
            "client-id",
            {
                "match": {} if all_methods else {"tools": sorted(set(self.client_id_tools))},
                "require_headers": {key: [] for key in headers},
            },
        )
        self.b.finding(
            "client-id",
            FindingStatus.APPROXIMATE,
            f"client ID enforcement becomes a presence check on {', '.join(headers)}; "
            "validating the credentials still needs MuleSoft API Manager or a jwt rule on a client claim",
        )

    # -- traits that only document gateway behavior ----------------------------------------------

    def _traits(self) -> None:
        rate_limited = sorted(
            {
                self._tool(m, r)
                for m, r, d in self.methods
                if {str(t).lower() for t in _trait_names(d.get("is"))} & _RATE_LIMIT_TRAITS
            }
        )
        if rate_limited:
            self.b.finding(
                "traits.rate-limited",
                FindingStatus.MANUAL,
                f"{', '.join(rate_limited)} are documented as rate limited, but the limits live in API Manager. "
                "Import the Flex Gateway or APIM policy for the numbers.",
            )


def _trait_names(value: Any) -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    names: list[str] = []
    for item in items:
        if isinstance(item, str):
            names.append(item)
        elif isinstance(item, dict):
            names.extend(str(k) for k in item)
    return names
