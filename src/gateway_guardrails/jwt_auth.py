"""Bearer-token validation for MCP and A2A requests."""

from __future__ import annotations

import json
import os
import time
import urllib.request
from collections.abc import Mapping
from typing import Any

import anyio
import jwt
from jwt import PyJWKClient

from .policy import JwtAuth

_FETCH_TIMEOUT_SECONDS = 5


class AuthError(Exception):
    """Authentication failed. ``status`` is the HTTP status to return."""

    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


class JwtVerifier:
    """Validates a token against one :class:`~gateway_guardrails.policy.JwtAuth` control."""

    def __init__(self, config: JwtAuth, *, env: Mapping[str, str] | None = None) -> None:
        self.config = config
        self._env = os.environ if env is None else env
        self._jwk_client: PyJWKClient | None = None
        self._public_keys = [k.encode() for k in config.public_keys]
        if config.jwks_url:
            self._jwk_client = self._new_jwk_client(config.jwks_url)
        self._discovery_expires = 0.0

    def _new_jwk_client(self, url: str) -> PyJWKClient:
        return PyJWKClient(
            url,
            cache_jwk_set=True,
            lifespan=self.config.jwks_cache_seconds,
            timeout=_FETCH_TIMEOUT_SECONDS,
        )

    def extract_token(self, headers: Mapping[str, str]) -> str:
        raw = headers.get(self.config.header)
        if not raw:
            raise AuthError(401, "missing credentials")
        if self.config.scheme is None:
            return raw.strip()
        scheme, _, token = raw.strip().partition(" ")
        if scheme.lower() != self.config.scheme.lower() or not token.strip():
            raise AuthError(401, f"expected {self.config.scheme} credentials")
        return token.strip()

    async def verify(self, headers: Mapping[str, str]) -> dict[str, Any]:
        token = self.extract_token(headers)
        keys = await self._signing_keys(token)
        last_error: Exception | None = None
        for key in keys:
            try:
                claims: dict[str, Any] = jwt.decode(
                    token,
                    key=key,
                    algorithms=self.config.algorithms,
                    audience=self.config.audiences or None,
                    issuer=self.config.issuers or None,
                    leeway=self.config.leeway_seconds,
                    options={
                        "require": self.config.require,
                        "verify_aud": bool(self.config.audiences),
                        "verify_iss": bool(self.config.issuers),
                    },
                )
            except jwt.InvalidSignatureError as exc:
                last_error = exc
                continue
            except jwt.ExpiredSignatureError as exc:
                raise AuthError(401, "token expired") from exc
            except jwt.InvalidAudienceError as exc:
                raise AuthError(401, "token audience not accepted") from exc
            except jwt.InvalidIssuerError as exc:
                raise AuthError(401, "token issuer not accepted") from exc
            except jwt.MissingRequiredClaimError as exc:
                raise AuthError(401, f"token missing claim {exc.claim!r}") from exc
            except jwt.PyJWTError as exc:
                raise AuthError(401, "invalid token") from exc
            self._check_claims(claims)
            return claims
        raise AuthError(401, "invalid token signature") from last_error

    def _check_claims(self, claims: Mapping[str, Any]) -> None:
        for name, expected in self.config.required_claims.items():
            actual = claims.get(name)
            if actual is None:
                raise AuthError(403, f"token missing claim {name!r}")
            have = _claim_values(name, actual)
            wanted = [expected] if isinstance(expected, str) else expected
            if not all(value in have for value in wanted):
                raise AuthError(403, f"claim {name!r} does not grant access")

    async def _signing_keys(self, token: str) -> list[Any]:
        if self.config.hmac_secret_env:
            secret = self._env.get(self.config.hmac_secret_env)
            if not secret:
                raise AuthError(503, "signing secret is not configured")
            return [secret.encode()]
        if self._public_keys:
            return list(self._public_keys)
        client = await self._jwk_client_for_request()
        try:
            signing_key = await anyio.to_thread.run_sync(client.get_signing_key_from_jwt, token)
        except jwt.PyJWKClientConnectionError as exc:
            raise AuthError(503, "signing keys unavailable") from exc
        except jwt.PyJWKClientError as exc:
            raise AuthError(401, "no signing key matches the token") from exc
        except jwt.DecodeError as exc:
            raise AuthError(401, "invalid token") from exc
        return [signing_key.key]

    async def _jwk_client_for_request(self) -> PyJWKClient:
        if self.config.jwks_url and self._jwk_client is not None:
            return self._jwk_client
        discovery_url = self.config.openid_config_url
        if discovery_url is None:  # pragma: no cover - guaranteed by JwtAuth validation
            raise AuthError(503, "signing keys unavailable")
        if self._jwk_client is None or time.monotonic() >= self._discovery_expires:
            try:
                jwks_uri = await anyio.to_thread.run_sync(_discover_jwks_uri, discovery_url)
            except (OSError, ValueError) as exc:
                if self._jwk_client is not None:
                    return self._jwk_client  # keep serving with the last known keys
                raise AuthError(503, "signing keys unavailable") from exc
            self._jwk_client = self._new_jwk_client(jwks_uri)
            self._discovery_expires = time.monotonic() + self.config.jwks_cache_seconds
        return self._jwk_client


def _claim_values(name: str, value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, str) and name in {"scope", "scp"}:
        return value.split()
    return [value]


def _discover_jwks_uri(url: str) -> str:
    if not url.startswith("https://") and not url.startswith("http://localhost"):
        raise ValueError("openid_config_url must use https")
    request = urllib.request.Request(url, headers={"Accept": "application/json"})  # noqa: S310 - scheme checked above
    with urllib.request.urlopen(request, timeout=_FETCH_TIMEOUT_SECONDS) as response:  # noqa: S310
        document = json.load(response)
    jwks_uri = document.get("jwks_uri") if isinstance(document, dict) else None
    if not isinstance(jwks_uri, str) or not jwks_uri:
        raise ValueError("OpenID configuration has no jwks_uri")
    return jwks_uri
