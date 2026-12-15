from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from gateway_guardrails import GuardrailMiddleware
from gateway_guardrails.cli import main
from gateway_guardrails.importers import FindingStatus, ImportResult
from gateway_guardrails.importers.raml import PLACEHOLDER_OPENID, import_raml, tool_name
from gateway_guardrails.policy import Policy

from .conftest import AUDIENCE, ISSUER, TokenFactory

EXAMPLE = Path(__file__).resolve().parent.parent / "examples/raml/orders-api.raml"


def rules(result: ImportResult) -> dict[str, dict[str, Any]]:
    return {r.id: r.model_dump(mode="json", exclude_none=True) for r in result.policy.rules}


def by_source(result: ImportResult) -> dict[str, set[FindingStatus]]:
    out: dict[str, set[FindingStatus]] = {}
    for f in result.findings:
        out.setdefault(f.source_path, set()).add(f.status)
    return out


@pytest.mark.parametrize(
    ("method", "path", "expected"),
    [
        ("post", "/orders", "post_orders"),
        ("GET", "/orders/{orderId}/items", "get_orders_orderid_items"),
        ("get", "/", "get"),
    ],
)
def test_tool_name_convention(method: str, path: str, expected: str) -> None:
    assert tool_name(method, path) == expected


def test_example_scopes_become_per_tool_rules() -> None:
    result = import_raml(
        EXAMPLE.read_text(),
        name="orders",
        openid_config_url="https://idp.example.com/.well-known/openid-configuration",
        audiences=["api://orders"],
    )
    by_id = rules(result)
    assert set(by_id["oauth2"]["match"]["tools"]) == {
        "get_orders",
        "post_orders",
        "get_orders_orderid",
        "delete_orders_orderid",
        "post_orders_orderid_refunds",
    }
    assert by_id["scope-orders-write"]["match"]["tools"] == ["delete_orders_orderid", "post_orders"]
    assert by_id["scope-orders-write"]["jwt"]["required_claims"] == {"scope": "orders:write"}
    assert by_id["scope-orders-refund"]["match"]["tools"] == ["post_orders_orderid_refunds"]
    assert by_id["scope-orders-read"]["jwt"]["audiences"] == ["api://orders"]
    assert by_id["client-id"]["require_headers"] == {"client_id": [], "client_secret": []}
    assert "get_health" not in by_id["oauth2"]["match"]["tools"]  # securedBy: [null]
    statuses = by_source(result)
    assert statuses["traits.rate-limited"] == {FindingStatus.MANUAL}
    assert FindingStatus.MANUAL not in statuses.get("securitySchemes", set())  # identity provider supplied
    assert Policy.from_yaml(result.policy.to_yaml()) == result.policy


def test_missing_identity_provider_fails_closed() -> None:
    result = import_raml(EXAMPLE.read_text())
    assert rules(result)["oauth2"]["jwt"]["openid_config_url"] == PLACEHOLDER_OPENID
    assert FindingStatus.MANUAL in by_source(result)["securitySchemes"]


def test_tool_map_overrides_names_and_reports_unused_entries() -> None:
    result = import_raml(
        EXAMPLE.read_text(),
        tool_map={"post /orders": "create_order", "DELETE /orders/{orderId}": "cancel_order", "PUT /nope": "x"},
    )
    write = rules(result)["scope-orders-write"]["match"]["tools"]
    assert write == ["cancel_order", "create_order"]
    statuses = by_source(result)
    assert statuses["tool_map[PUT /nope]"] == {FindingStatus.MANUAL}
    assert "tools" not in statuses  # no naming-convention warning when a map is given


def test_api_wide_oauth_with_several_scopes_and_anonymous_option() -> None:
    raml = """#%RAML 1.0
title: T
securitySchemes:
  oauth: {type: OAuth 2.0}
securedBy: [oauth]
/a:
  get:
    securedBy: [oauth: {scopes: [x:read, x:admin]}]
/b:
  get:
    securedBy: [oauth, null]
"""
    result = import_raml(raml)
    by_id = rules(result)
    assert by_id["oauth2"]["match"] == {"methods": [], "tools": []}  # every method: catch-all
    assert by_id["scope-x-admin-x-read"]["jwt"]["required_claims"] == {"scope": ["x:admin", "x:read"]}
    messages = " ".join(f.message for f in result.findings)
    assert "requires all of them" in messages
    assert "get_b" in messages
    assert "anonymous" in messages


def test_pass_through_client_id_scheme_and_other_schemes() -> None:
    raml = """#%RAML 1.0
title: T
securitySchemes:
  client-id-enforcement:
    type: Pass Through
    describedBy:
      headers:
        X-Client-Id: {type: string}
        X-Client-Secret: {type: string}
  basic: {type: Basic Authentication}
  custom: {type: x-hmac-signature}
/a:
  get:
    securedBy: [client-id-enforcement]
  post:
    securedBy: [basic]
"""
    result = import_raml(raml)
    by_id = rules(result)
    assert by_id["client-id"]["match"]["tools"] == ["get_a"]
    assert by_id["client-id"]["require_headers"] == {"x-client-id": [], "x-client-secret": []}
    statuses = by_source(result)
    assert statuses["securitySchemes.basic"] == {FindingStatus.MANUAL}
    assert statuses["securitySchemes.custom"] == {FindingStatus.UNSUPPORTED}
    assert "oauth2" not in by_id


def test_includes_are_reported_never_read(tmp_path: Path) -> None:
    secret = tmp_path / "secret.raml"
    secret.write_text("SHOULD-NEVER-BE-READ")
    raml = f"""#%RAML 1.0
title: T
securitySchemes:
  oauth: !include {secret}
types:
  Order: !include types/order.raml
/a:
  get:
"""
    result = import_raml(raml)
    assert "SHOULD-NEVER-BE-READ" not in result.policy.to_yaml()
    statuses = by_source(result)
    assert statuses["$.securitySchemes.oauth"] == {FindingStatus.MANUAL}
    assert statuses["$.types.Order"] == {FindingStatus.MANUAL}


@pytest.mark.parametrize("text", ["openapi: 3.0.0\n", "#%RAML 0.8\ntitle: old\n", "#%RAML 1.0\n- not a mapping\n"])
def test_rejects_non_raml(text: str) -> None:
    with pytest.raises(ValueError, match="RAML"):
        import_raml(text)


def test_empty_api_reports_nothing_to_enforce() -> None:
    result = import_raml("#%RAML 1.0\ntitle: Empty\n")
    assert result.policy.rules == []
    assert FindingStatus.MANUAL in by_source(result)["$"]


@pytest.mark.anyio
async def test_generated_policy_enforces_raml_scopes_end_to_end(jwks_server: Any, make_token: TokenFactory) -> None:
    result = import_raml(
        EXAMPLE.read_text(),
        name="orders",
        openid_config_url=f"{jwks_server.base}/.well-known/openid-configuration",
        issuers=[ISSUER],
        audiences=[AUDIENCE],
    )
    calls: list[str] = []

    async def upstream(scope: dict[str, Any], receive: Any, send: Any) -> None:
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        calls.append(body.decode())
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": b'{"jsonrpc":"2.0","id":1,"result":{}}'})

    app = GuardrailMiddleware(upstream, result.policy)
    client_id = {"client_id": "agent-app", "client_secret": "s3cret"}

    def call(tool: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": {}}}

    def auth(scope: str) -> dict[str, str]:
        return {**client_id, "authorization": f"Bearer {make_token(scope=scope, headers={'kid': 'key-1'})}"}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        assert (await c.post("/mcp", json=call("get_orders"), headers=auth("orders:read"))).status_code == 200
        assert (await c.post("/mcp", json=call("post_orders"), headers=auth("orders:read"))).status_code == 403
        assert (
            await c.post("/mcp", json=call("post_orders"), headers=auth("orders:read orders:write"))
        ).status_code == 200
        assert (
            await c.post("/mcp", json=call("post_orders_orderid_refunds"), headers=auth("orders:read orders:write"))
        ).status_code == 403
        missing_client = {"authorization": auth("orders:read")["authorization"]}
        assert (await c.post("/mcp", json=call("get_orders"), headers=missing_client)).status_code == 403
        assert (await c.post("/mcp", json=call("get_health"))).status_code == 200  # securedBy: [null]
    assert len(calls) == 3


def test_cli_raml_options(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    tool_map = tmp_path / "tools.yaml"
    tool_map.write_text('"POST /orders": create_order\n')
    out = tmp_path / "policy.yaml"
    code = main(
        [
            "import", "raml", str(EXAMPLE), "-o", str(out), "--fail-on", "unsupported",
            "--openid-config-url", "https://idp.example.com/.well-known/openid-configuration",
            "--issuer", "https://idp.example.com/", "--audience", "api://orders", "--tool-map", str(tool_map),
        ]
    )  # fmt: skip
    assert code == 0
    assert "create_order" in out.read_text()
    assert main(["import", "apim", str(EXAMPLE), "--audience", "x"]) == 2
    bad_map = tmp_path / "bad.yaml"
    bad_map.write_text("- not a mapping\n")
    assert main(["import", "raml", str(EXAMPLE), "--tool-map", str(bad_map)]) == 2
    assert "only supported for raml" in capsys.readouterr().err
