from __future__ import annotations

import base64
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from gateway_guardrails.importers import FindingStatus, ImportResult
from gateway_guardrails.importers.apim import import_apim
from gateway_guardrails.importers.mulesoft import import_mulesoft
from gateway_guardrails.policy import Policy

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def statuses(result: ImportResult, prefix: str) -> set[FindingStatus]:
    return {f.status for f in result.findings if f.source_path.startswith(prefix)}


def rules(result: ImportResult) -> dict[str, dict]:
    return {r.id: r.model_dump(mode="json", exclude_none=True) for r in result.policy.rules}


# -- Azure APIM -------------------------------------------------------------------


def test_apim_example_end_to_end() -> None:
    result = import_apim((EXAMPLES / "apim/payments-api-policy.xml").read_text(), name="payments")
    by_id = rules(result)
    assert by_id["ip-allow"]["ip_filter"]["allow"] == ["203.0.113.10/32", "10.20.0.0/16"]
    assert by_id["header-x-tenant-id"]["require_headers"] == {"x-tenant-id": ["contoso", "fabrikam"]}
    jwt = by_id["validate-jwt"]["jwt"]
    assert jwt["openid_config_url"].endswith("/v2.0/.well-known/openid-configuration")
    assert jwt["audiences"] == ["api://payments-mcp"]
    assert jwt["required_claims"] == {"roles": "Payments.Agent"}
    assert jwt["leeway_seconds"] == 60
    assert by_id["rate-limit"]["rate_limit"] == {"requests": 100, "per_seconds": 60.0, "key": "principal"}
    assert by_id["rate-limit-transfer_funds"]["match"]["tools"] == ["transfer_funds"]
    assert by_id["rate-limit-transfer_funds"]["rate_limit"]["requests"] == 5
    assert by_id["rate-limit-by-key"]["rate_limit"]["key"] == "ip"

    assert statuses(result, "inbound/base") == {FindingStatus.MANUAL}
    assert statuses(result, "inbound/ip-filter") == {FindingStatus.EXACT}
    assert statuses(result, "inbound/set-header") == {FindingStatus.UNSUPPORTED}
    assert statuses(result, "outbound/set-header") == {FindingStatus.UNSUPPORTED}
    assert result.has_gaps()
    # The generated document must load through the normal policy loader.
    assert Policy.from_yaml(result.policy.to_yaml()) == result.policy


def test_apim_operation_scope_limits_rules_to_one_tool() -> None:
    xml = '<policies><inbound><rate-limit calls="3" renewal-period="10" /></inbound></policies>'
    result = import_apim(xml, tool="transfer_funds")
    assert result.policy.rules[0].match.tools == ["transfer_funds"]


def test_apim_symmetric_key_is_never_copied() -> None:
    secret = base64.b64encode(b"super-secret-signing-key-material").decode()
    xml = f"""<policies><inbound><validate-jwt header-name="Authorization" require-expiration-time="false">
      <issuer-signing-keys><key>{secret}</key></issuer-signing-keys></validate-jwt></inbound></policies>"""
    result = import_apim(xml)
    output = result.policy.to_yaml()
    assert secret not in output
    jwt = result.policy.rules[0].jwt
    assert jwt is not None
    assert jwt.hmac_secret_env == "GATEWAY_GUARDRAILS_JWT_SECRET"
    assert jwt.require == []  # require-expiration-time="false" is preserved
    assert FindingStatus.MANUAL in statuses(result, "inbound/validate-jwt")


def test_apim_rsa_modulus_becomes_pem() -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    numbers = key.public_numbers()

    def b64(value: int) -> str:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    xml = f"""<policies><inbound><validate-jwt header-name="Authorization">
      <issuer-signing-keys><key n="{b64(numbers.n)}" e="{b64(numbers.e)}" /></issuer-signing-keys>
      <required-claims><claim name="tenant" /></required-claims></validate-jwt></inbound></policies>"""
    result = import_apim(xml)
    jwt = result.policy.rules[0].jwt
    assert jwt is not None
    assert jwt.public_keys[0].startswith("-----BEGIN PUBLIC KEY-----")
    assert "tenant" in jwt.require
    assert statuses(result, "inbound/validate-jwt") == {FindingStatus.EXACT}


def test_apim_azure_ad_token() -> None:
    xml = """<policies><inbound><validate-azure-ad-token tenant-id="11111111-2222-3333-4444-555555555555">
      <client-application-ids><application-id>abc</application-id></client-application-ids>
      <audiences><audience>api://agents</audience></audiences></validate-azure-ad-token></inbound></policies>"""
    result = import_apim(xml)
    jwt = result.policy.rules[0].jwt
    assert jwt is not None
    assert "11111111-2222-3333-4444-555555555555" in (jwt.openid_config_url or "")
    assert len(jwt.issuers) == 2
    assert jwt.audiences == ["api://agents"]
    assert FindingStatus.MANUAL in statuses(result, "inbound/validate-azure-ad-token")


@pytest.mark.parametrize(
    ("element", "status"),
    [
        ('<rate-limit calls="@(5)" renewal-period="60" />', FindingStatus.UNSUPPORTED),
        (
            '<rate-limit-by-key calls="5" renewal-period="60" counter-key="@(context.Variables[&quot;x&quot;])" />',
            FindingStatus.UNSUPPORTED,
        ),
        (
            '<rate-limit-by-key calls="5" renewal-period="60" counter-key="@(context.Request.Headers.GetValueOrDefault(&quot;X-Agent&quot;,&quot;&quot;))" />',
            FindingStatus.EXACT,
        ),
        (
            '<rate-limit-by-key calls="5" renewal-period="60" counter-key="@(context.Subscription.Id)" />',
            FindingStatus.APPROXIMATE,
        ),
        (
            '<rate-limit-by-key calls="5" renewal-period="60" counter-key="@(context.Request.IpAddress)" increment-condition="@(true)" />',
            FindingStatus.UNSUPPORTED,
        ),
        ('<quota calls="10000" bandwidth="40000" renewal-period="86400" />', FindingStatus.UNSUPPORTED),
        (
            '<quota-by-key calls="10" renewal-period="60" counter-key="@(context.Request.IpAddress)" />',
            FindingStatus.EXACT,
        ),
        ('<ip-filter action="block"><address>1.2.3.4</address></ip-filter>', FindingStatus.UNSUPPORTED),
        ('<ip-filter action="forbid"><address>not-an-ip</address></ip-filter>', FindingStatus.UNSUPPORTED),
        ('<check-header name="X-A" ignore-case="true"><value>a</value></check-header>', FindingStatus.APPROXIMATE),
        ('<validate-jwt query-parameter-name="token" />', FindingStatus.UNSUPPORTED),
        ('<validate-jwt header-name="Authorization" />', FindingStatus.UNSUPPORTED),
        ('<choose><when condition="@(true)" /></choose>', FindingStatus.UNSUPPORTED),
    ],
)
def test_apim_element_statuses(element: str, status: FindingStatus) -> None:
    result = import_apim(f"<policies><inbound>{element}</inbound></policies>")
    assert status in {f.status for f in result.findings}


def test_apim_rejects_unexpected_documents_and_entities() -> None:
    with pytest.raises(ValueError, match="expected an APIM"):
        import_apim("<root />")
    xxe = '<?xml version="1.0"?><!DOCTYPE p [<!ENTITY x SYSTEM "file:///etc/passwd">]><policies>&x;</policies>'
    with pytest.raises(Exception, match=r"(?i)entit|forbidden"):
        import_apim(xxe)


def test_apim_inbound_fragment_and_empty_policy() -> None:
    result = import_apim("<inbound><base /></inbound>")
    assert result.policy.rules == []
    assert any(f.source_path == "$" for f in result.findings)


# -- MuleSoft Flex Gateway -----------------------------------------------------------


def test_mulesoft_example_end_to_end() -> None:
    result = import_mulesoft(
        (EXAMPLES / "mulesoft/flex-gateway-policies.yaml").read_text(), name="orders", protocol="a2a"
    )
    policy = result.policy
    assert policy.protocol == "a2a"
    assert policy.client_ip.source == "x-forwarded-for"
    by_id = rules(result)
    assert by_id["ip-allow"]["ip_filter"]["allow"] == ["192.168.1.1/32", "192.168.3.0/30", "10.40.0.0/16"]
    jwt = by_id["jwt-validation"]["jwt"]
    assert jwt["jwks_url"] == "https://idp.example.com/.well-known/jwks.json"
    assert jwt["jwks_cache_seconds"] == 3600
    assert jwt["audiences"] == ["orders-agent", "orders-agent-staging"]
    assert jwt["require"] == ["exp"]
    assert jwt["required_claims"] == {"scope": "orders:write"}
    assert by_id["rate-limit"]["rate_limit"] == {"requests": 20, "per_seconds": 60.0, "key": "header:x-agent-id"}
    assert by_id["rate-limit-2"]["rate_limit"]["per_seconds"] == 3600.0

    paths = {f.source_path: f.status for f in result.findings}
    assert paths["doc[0].spec.policies[1].config.mandatoryCustomClaims[1]"] is FindingStatus.UNSUPPORTED
    assert paths["doc[0].spec.policies[3]"] is FindingStatus.MANUAL
    assert paths["doc[1].spec.sharedStorage"] is FindingStatus.APPROXIMATE
    assert Policy.from_yaml(policy.to_yaml()) == policy


def test_mulesoft_bare_policy_list_and_policy_binding() -> None:
    text = """
- policyRef: {name: ip-blocklist-flex}
  config: {ips: ["10.0.0.1"], ipExpression: "#[attributes.remoteAddress]"}
---
apiVersion: gateway.mulesoft.com/v1alpha1
kind: PolicyBinding
metadata: {name: rl}
spec:
  targetRef: {name: orders-api}
  policyRef: {name: rate-limiting-flex}
  config:
    rateLimits: [{maximumRequests: 3, timePeriodInMilliseconds: 6000}]
    keySelector: "#[attributes.method]"
    clusterizable: false
  rules: [{path: /orders}]
"""
    result = import_mulesoft(text)
    by_id = rules(result)
    assert by_id["ip-deny"]["ip_filter"]["deny"] == ["10.0.0.1/32"]
    assert result.policy.client_ip.source == "peer"
    assert by_id["rate-limit"]["rate_limit"]["key"] == "method"
    assert statuses(result, "doc[1].spec.rules") == {FindingStatus.APPROXIMATE}


def test_mulesoft_hmac_and_custom_token_header() -> None:
    text = """
- policyRef: {name: jwt-validation-flex}
  config:
    jwtOrigin: customExpression
    jwtExpression: "#[attributes.headers['x-agent-jwt']]"
    signingMethod: hmac
    signingKeyLength: 512
    textKey: do-not-copy-this-secret
    futureSetting: true
"""
    result = import_mulesoft(text)
    jwt = result.policy.rules[0].jwt
    assert jwt is not None
    assert jwt.header == "x-agent-jwt"
    assert jwt.scheme is None
    assert jwt.algorithms == ["HS512"]
    assert "do-not-copy-this-secret" not in result.policy.to_yaml()
    messages = " ".join(f.message for f in result.findings)
    assert "futureSetting" in messages


@pytest.mark.parametrize(
    "policy",
    [
        "{policyRef: {name: jwt-validation-flex}, config: {signingMethod: none}}",
        "{policyRef: {name: jwt-validation-flex}, config: {jwtOrigin: customExpression, jwtExpression: '#[vars.t]'}}",
        "{policyRef: {name: jwt-validation-flex}, config: {jwtKeyOrigin: jwks}}",
        "{policyRef: {name: rate-limiting-flex}, config: {rateLimits: [{maximumRequests: 1, timePeriodInMilliseconds: 1}], keySelector: '#[payload.x]'}}",
        "{policyRef: {name: ip-allowlist-flex}, config: {ips: ['999.1']}}",
        "{policyRef: {name: ip-allowlist-flex}, config: {ips: ['10.0.0.1'], ipExpression: '#[attributes.headers[\"x-real-ip\"]]'}}",
        "{policyRef: {name: header-injection-flex}, config: {}}",
    ],
)
def test_mulesoft_untranslatable_policies_produce_no_rule(policy: str) -> None:
    result = import_mulesoft(f"- {policy}\n")
    assert result.policy.rules == []
    assert FindingStatus.UNSUPPORTED in {f.status for f in result.findings}


def test_mulesoft_empty_document() -> None:
    result = import_mulesoft("apiVersion: v1\nkind: Service\n")
    assert result.policy.rules == []
    assert {f.status for f in result.findings} == {FindingStatus.MANUAL}
