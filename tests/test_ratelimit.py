from __future__ import annotations

import fakeredis
import pytest

from gateway_guardrails.ratelimit import InMemoryRateLimiter, RedisRateLimiter


class Clock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.mark.anyio
async def test_in_memory_fixed_window() -> None:
    clock = Clock(1000.0)
    limiter = InMemoryRateLimiter(clock=clock)
    results = [await limiter.hit("k", 2, 10) for _ in range(3)]
    assert [r.allowed for r in results] == [True, True, False]
    assert results[0].remaining == 1
    assert results[2].retry_after == pytest.approx(10.0)
    clock.now = 1010.0  # next window
    assert (await limiter.hit("k", 2, 10)).allowed
    assert (await limiter.hit("other", 2, 10)).allowed


@pytest.mark.anyio
async def test_in_memory_eviction_bounds_memory() -> None:
    clock = Clock(0.0)
    limiter = InMemoryRateLimiter(clock=clock, max_keys=4)
    for i in range(4):
        await limiter.hit(f"k{i}", 1, 10)
    clock.now = 20.0  # all existing counters are stale
    await limiter.hit("fresh", 1, 10)
    assert len(limiter._counters) == 1
    for i in range(10):
        await limiter.hit(f"n{i}", 1, 10)
    assert len(limiter._counters) <= 4


@pytest.mark.anyio
async def test_redis_shared_budget_across_instances() -> None:
    server = fakeredis.FakeServer()
    clock = Clock(5000.0)
    replica_a = RedisRateLimiter(fakeredis.FakeAsyncRedis(server=server), clock=clock)
    replica_b = RedisRateLimiter(fakeredis.FakeAsyncRedis(server=server), clock=clock)
    assert (await replica_a.hit("k", 2, 60)).allowed
    assert (await replica_b.hit("k", 2, 60)).allowed
    denied = await replica_a.hit("k", 2, 60)
    assert not denied.allowed
    assert denied.retry_after == pytest.approx(40.0)  # 5000 is 20s into a 60s window
    clock.now = 5040.0
    assert (await replica_b.hit("k", 2, 60)).allowed
