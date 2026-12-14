"""Policy evaluation.

Controls run in a fixed order regardless of how rules are listed, so that cheap,
unauthenticated checks reject traffic before it can consume a rate-limit budget:

1. ``ip_filter``
2. ``require_headers``
3. ``jwt`` (the first passing JWT rule establishes the principal)
4. ``rate_limit``

The first failing control denies the whole request. JSON-RPC batches are denied as a
unit if any call in the batch is denied (fail closed).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, TypeVar

from .jwt_auth import AuthError, JwtVerifier
from .policy import Policy, Rule
from .ratelimit import InMemoryRateLimiter, RateLimiter

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_PHASES = ("ip_filter", "require_headers", "jwt", "rate_limit")


@dataclass(frozen=True)
class Call:
    """One JSON-RPC request inside an HTTP request."""

    method: str
    tool: str | None = None
    id: Any = None


@dataclass(frozen=True)
class RequestContext:
    path: str
    headers: Mapping[str, str]
    """Lower-cased header names."""
    client_ip: IPAddress | None
    calls: Sequence[Call] = ()


@dataclass(frozen=True)
class Decision:
    allowed: bool
    status: int = 200
    rule_id: str | None = None
    reason: str | None = None
    principal: Mapping[str, Any] | None = None
    retry_after: float | None = None
    evaluated: tuple[str, ...] = field(default_factory=tuple)

    @property
    def subject(self) -> str | None:
        if not self.principal:
            return None
        sub = self.principal.get("sub")
        return str(sub) if sub is not None else None


_T = TypeVar("_T")


def _required(value: _T | None, rule: Rule) -> _T:
    if value is None:  # pragma: no cover - guaranteed by Rule validation
        raise RuntimeError(f"rule {rule.id!r} reached the wrong phase")
    return value


def _allow(principal: Mapping[str, Any] | None, evaluated: list[str]) -> Decision:
    return Decision(True, principal=principal, evaluated=tuple(evaluated))


class GuardrailEngine:
    def __init__(
        self,
        policy: Policy,
        *,
        limiter: RateLimiter | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.policy = policy
        self.limiter: RateLimiter = limiter or InMemoryRateLimiter()
        self._verifiers = {rule.id: JwtVerifier(rule.jwt, env=env) for rule in policy.rules if rule.jwt}
        self._by_phase = {phase: [r for r in policy.rules if r.control == phase] for phase in _PHASES}

    def matching_calls(self, rule: Rule, ctx: RequestContext) -> list[Call | None]:
        """Calls the rule applies to. ``[None]`` means "the request as a whole"."""
        if rule.match.is_catch_all:
            return list(ctx.calls) if ctx.calls else [None]
        matched: list[Call | None] = []
        for call in ctx.calls:
            if rule.match.methods and call.method not in rule.match.methods:
                continue
            if rule.match.tools and (call.method != "tools/call" or call.tool not in rule.match.tools):
                continue
            matched.append(call)
        return matched

    async def evaluate(self, ctx: RequestContext) -> Decision:
        principal: Mapping[str, Any] | None = None
        evaluated: list[str] = []
        for phase in _PHASES:
            for rule in self._by_phase[phase]:
                calls = self.matching_calls(rule, ctx)
                if not calls:
                    continue
                evaluated.append(rule.id)
                if phase == "ip_filter":
                    denied = self._check_ip(rule, ctx)
                elif phase == "require_headers":
                    denied = self._check_headers(rule, ctx)
                elif phase == "jwt":
                    try:
                        claims = await self._verifiers[rule.id].verify(ctx.headers)
                    except AuthError as exc:
                        denied = Decision(False, exc.status, rule.id, exc.reason)
                    else:
                        principal = principal or claims
                        denied = None
                else:
                    denied = await self._check_rate(rule, ctx, calls, principal)
                if denied is not None:
                    return Decision(
                        False,
                        denied.status,
                        denied.rule_id,
                        denied.reason,
                        principal=principal,
                        retry_after=denied.retry_after,
                        evaluated=tuple(evaluated),
                    )
        return _allow(principal, evaluated)

    def _check_ip(self, rule: Rule, ctx: RequestContext) -> Decision | None:
        ip_filter = _required(rule.ip_filter, rule)
        ip = ctx.client_ip
        if ip is None:
            return Decision(False, 403, rule.id, "client address unknown")
        if any(ip in net for net in ip_filter.deny):
            return Decision(False, 403, rule.id, "client address denied")
        if ip_filter.allow and not any(ip in net for net in ip_filter.allow):
            return Decision(False, 403, rule.id, "client address not allowed")
        return None

    def _check_headers(self, rule: Rule, ctx: RequestContext) -> Decision | None:
        for name, accepted in _required(rule.require_headers, rule).items():
            value = ctx.headers.get(name)
            if value is None:
                return Decision(False, 403, rule.id, f"missing header {name}")
            if accepted and value not in accepted:
                return Decision(False, 403, rule.id, f"header {name} not accepted")
        return None

    async def _check_rate(
        self,
        rule: Rule,
        ctx: RequestContext,
        calls: list[Call | None],
        principal: Mapping[str, Any] | None,
    ) -> Decision | None:
        limit = _required(rule.rate_limit, rule)
        for call in calls:
            key = f"{self.policy.name}:{rule.id}:{self._key_value(limit.key, ctx, call, principal)}"
            result = await self.limiter.hit(key, limit.requests, limit.per_seconds)
            if not result.allowed:
                return Decision(False, 429, rule.id, "rate limit exceeded", retry_after=result.retry_after)
        return None

    @staticmethod
    def _key_value(
        key: str,
        ctx: RequestContext,
        call: Call | None,
        principal: Mapping[str, Any] | None,
    ) -> str:
        if key == "global":
            return "*"
        if key == "ip":
            return f"ip={ctx.client_ip}"
        if key == "method":
            return f"method={call.method if call else ''}"
        if key == "principal":
            sub = principal.get("sub") if principal else None
            # Unauthenticated callers share a per-address bucket rather than a global one.
            return f"sub={sub}" if sub is not None else f"anon-ip={ctx.client_ip}"
        header = key.removeprefix("header:")
        return f"{header}={ctx.headers.get(header, '')}"
