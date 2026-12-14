"""Fixed-window rate limiters.

Fixed windows match the semantics of Azure APIM ``rate-limit``/``quota`` and MuleSoft
``rate-limiting-flex`` (N requests per period), which keeps imported policies faithful.

Use :class:`InMemoryRateLimiter` for a single replica and :class:`RedisRateLimiter`
when several replicas must share one budget.
"""

from __future__ import annotations

import asyncio
import math
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from redis.asyncio import Redis


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    remaining: int
    retry_after: float
    """Seconds until the current window resets."""


class RateLimiter(Protocol):
    async def hit(self, key: str, limit: int, window_seconds: float) -> RateLimitResult:
        """Consume one request from ``key``'s budget for the current window."""
        ...


def _window_start(now: float, window: float) -> float:
    return math.floor(now / window) * window


class InMemoryRateLimiter:
    """Process-local limiter. Counters are not shared between replicas or workers."""

    def __init__(self, *, clock: Callable[[], float] = time.time, max_keys: int = 100_000) -> None:
        self._clock = clock
        self._max_keys = max_keys
        self._counters: dict[str, tuple[float, int]] = {}
        self._lock = asyncio.Lock()

    async def hit(self, key: str, limit: int, window_seconds: float) -> RateLimitResult:
        async with self._lock:
            now = self._clock()
            start = _window_start(now, window_seconds)
            current_start, count = self._counters.get(key, (start, 0))
            if current_start != start:
                count = 0
            retry_after = max(0.0, start + window_seconds - now)
            if count >= limit:
                return RateLimitResult(False, 0, retry_after)
            if key not in self._counters and len(self._counters) >= self._max_keys:
                self._evict(now, window_seconds)
            self._counters[key] = (start, count + 1)
            return RateLimitResult(True, limit - count - 1, retry_after)

    def _evict(self, now: float, window_seconds: float) -> None:
        # Drop counters from past windows; if still full, drop the oldest half.
        stale = [k for k, (s, _) in self._counters.items() if s + window_seconds <= now]
        for k in stale:
            del self._counters[k]
        if len(self._counters) >= self._max_keys:
            oldest = sorted(self._counters.items(), key=lambda item: item[1][0])
            for k, _ in oldest[: len(oldest) // 2]:
                del self._counters[k]


class RedisRateLimiter:
    """Distributed limiter: one shared budget across every replica using the same Redis."""

    def __init__(
        self,
        redis: Redis,
        *,
        prefix: str = "gateway-guardrails",
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._redis = redis
        self._prefix = prefix
        self._clock = clock

    @classmethod
    def from_url(cls, url: str, **kwargs: object) -> RedisRateLimiter:
        try:
            from redis.asyncio import Redis
        except ImportError as exc:  # pragma: no cover - exercised only without the extra
            raise RuntimeError("Redis support requires: pip install 'gateway-guardrails[redis]'") from exc
        return cls(Redis.from_url(url), **kwargs)  # type: ignore[arg-type]

    async def hit(self, key: str, limit: int, window_seconds: float) -> RateLimitResult:
        now = self._clock()
        start = _window_start(now, window_seconds)
        redis_key = f"{self._prefix}:{key}:{int(start * 1000)}"
        ttl_ms = max(1, math.ceil((start + window_seconds - now) * 1000)) + 1000
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.incr(redis_key)
            pipe.pexpire(redis_key, ttl_ms)
            count, _ = await pipe.execute()
        retry_after = max(0.0, start + window_seconds - now)
        if int(count) > limit:
            return RateLimitResult(False, 0, retry_after)
        return RateLimitResult(True, limit - int(count), retry_after)
