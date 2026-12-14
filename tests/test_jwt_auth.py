from __future__ import annotations

import time

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from gateway_guardrails.jwt_auth import AuthError, JwtVerifier
from gateway_guardrails.policy import JwtAuth

from .conftest import AUDIENCE, ISSUER, TokenFactory


def bearer(token: str) -> dict[str, str]:
    return {"authorization": f"Bearer {token}"}


def verifier(public_pem: str, **overrides: object) -> JwtVerifier:
    config = {"public_keys": [public_pem], "issuers": [ISSUER], "audiences": [AUDIENCE], **overrides}
    return JwtVerifier(JwtAuth.model_validate(config))


@pytest.mark.anyio
async def test_valid_token_returns_claims(public_pem: str, make_token: TokenFactory) -> None:
    claims = await verifier(public_pem).verify(bearer(make_token(scope="payments:read payments:write")))
    assert claims["sub"] == "agent-1"


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("claims", "reason"),
    [
        ({"exp": int(time.time()) - 3600}, "token expired"),
        ({"aud": "api://other"}, "audience"),
        ({"iss": "https://evil.example.com/"}, "issuer"),
        ({"exp": None}, "missing claim 'exp'"),
    ],
)
async def test_rejected_claims(public_pem: str, make_token: TokenFactory, claims: dict, reason: str) -> None:
    with pytest.raises(AuthError, match=reason) as info:
        await verifier(public_pem).verify(bearer(make_token(**claims)))
    assert info.value.status == 401


@pytest.mark.anyio
async def test_wrong_signing_key(public_pem: str, make_token: TokenFactory, other_rsa_key: rsa.RSAPrivateKey) -> None:
    with pytest.raises(AuthError, match="signature"):
        await verifier(public_pem).verify(bearer(make_token(key=other_rsa_key)))


@pytest.mark.anyio
async def test_algorithm_confusion_is_rejected(public_pem: str, make_token: TokenFactory) -> None:
    # Classic attack: sign with HS256 using the public key as the HMAC secret.
    # PyJWT refuses to build this token, so forge it by hand.
    import base64
    import hashlib
    import hmac
    import json

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    payload = pyjwt.decode(make_token(), options={"verify_signature": False})
    signing_input = f"{b64(json.dumps({'alg': 'HS256', 'typ': 'JWT'}).encode())}.{b64(json.dumps(payload).encode())}"
    signature = hmac.new(public_pem.encode(), signing_input.encode(), hashlib.sha256).digest()
    forged_token = f"{signing_input}.{b64(signature)}"
    with pytest.raises(AuthError) as info:
        await verifier(public_pem).verify(bearer(forged_token))
    assert info.value.status == 401


@pytest.mark.anyio
async def test_unsigned_token_is_rejected(public_pem: str) -> None:
    token = pyjwt.encode({"sub": "x", "exp": int(time.time()) + 60}, key=None, algorithm="none")
    with pytest.raises(AuthError):
        await verifier(public_pem).verify(bearer(token))


@pytest.mark.anyio
@pytest.mark.parametrize(
    "headers",
    [{}, {"authorization": "Basic abc"}, {"authorization": "Bearer "}],
)
async def test_missing_or_malformed_credentials(public_pem: str, headers: dict[str, str]) -> None:
    with pytest.raises(AuthError) as info:
        await verifier(public_pem).verify(headers)
    assert info.value.status == 401


@pytest.mark.anyio
async def test_custom_header_without_scheme(public_pem: str, make_token: TokenFactory) -> None:
    v = verifier(public_pem, header="X-Agent-Token", scheme=None)
    assert (await v.verify({"x-agent-token": make_token()}))["sub"] == "agent-1"


@pytest.mark.anyio
async def test_required_claims(public_pem: str, make_token: TokenFactory) -> None:
    v = verifier(public_pem, required_claims={"scope": "payments:write", "roles": ["agent", "payments"]})
    ok = make_token(scope="payments:read payments:write", roles=["agent", "payments", "x"])
    assert await v.verify(bearer(ok))
    with pytest.raises(AuthError, match="scope") as info:
        await v.verify(bearer(make_token(scope="payments:read", roles=["agent", "payments"])))
    assert info.value.status == 403
    with pytest.raises(AuthError, match="roles"):
        await v.verify(bearer(make_token(scope="payments:write", roles=["agent"])))
    with pytest.raises(AuthError, match="missing claim 'roles'"):
        await v.verify(bearer(make_token(scope="payments:write")))


@pytest.mark.anyio
async def test_hmac_secret_from_environment(make_token: TokenFactory) -> None:
    secret = "s" * 48
    config = JwtAuth(hmac_secret_env="JWT_SECRET", algorithms=["HS256"])
    v = JwtVerifier(config, env={"JWT_SECRET": secret})
    assert await v.verify(bearer(make_token(key=secret, algorithm="HS256")))
    unconfigured = JwtVerifier(config, env={})
    with pytest.raises(AuthError) as info:
        await unconfigured.verify(bearer(make_token(key=secret, algorithm="HS256")))
    assert info.value.status == 503


@pytest.mark.anyio
async def test_jwks_url(jwks_server, make_token: TokenFactory) -> None:  # type: ignore[no-untyped-def]
    v = JwtVerifier(JwtAuth(jwks_url=f"{jwks_server.base}/jwks", audiences=[AUDIENCE]))
    token = make_token(headers={"kid": "key-1"})
    assert (await v.verify(bearer(token)))["sub"] == "agent-1"
    assert (await v.verify(bearer(token)))["sub"] == "agent-1"
    assert jwks_server.hits["/jwks"] == 1  # cached
    with pytest.raises(AuthError, match="no signing key"):
        await v.verify(bearer(make_token(headers={"kid": "unknown"})))


@pytest.mark.anyio
async def test_openid_discovery(jwks_server, make_token: TokenFactory) -> None:  # type: ignore[no-untyped-def]
    url = f"{jwks_server.base}/.well-known/openid-configuration"
    v = JwtVerifier(JwtAuth(openid_config_url=url, issuers=[ISSUER], audiences=[AUDIENCE]))
    assert (await v.verify(bearer(make_token(headers={"kid": "key-1"}))))["sub"] == "agent-1"
    assert jwks_server.hits[url.removeprefix(jwks_server.base)] == 1


@pytest.mark.anyio
async def test_unreachable_key_source_fails_closed(make_token: TokenFactory) -> None:
    v = JwtVerifier(JwtAuth(jwks_url="http://127.0.0.1:9/jwks"))
    with pytest.raises(AuthError) as info:
        await v.verify(bearer(make_token(headers={"kid": "key-1"})))
    assert info.value.status == 503
    d = JwtVerifier(JwtAuth(openid_config_url="http://localhost:9/.well-known/openid-configuration"))
    with pytest.raises(AuthError) as info:
        await d.verify(bearer(make_token(headers={"kid": "key-1"})))
    assert info.value.status == 503


@pytest.mark.anyio
async def test_openid_requires_https(make_token: TokenFactory) -> None:
    d = JwtVerifier(JwtAuth(openid_config_url="http://idp.example.com/.well-known/openid-configuration"))
    with pytest.raises(AuthError) as info:
        await d.verify(bearer(make_token()))
    assert info.value.status == 503
