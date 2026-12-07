"""Atomic sliding-window rate limiter with Redis Lua backend and in-memory fallback."""

from __future__ import annotations

import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any

from loguru import logger

try:
    import redis.asyncio as redis_async
except ImportError:  # pragma: no cover - redis is in dependencies
    redis_async = None  # type: ignore[assignment]

_REDIS_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local cutoff = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local window = tonumber(ARGV[4])
local member = ARGV[5]

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_after = window
    if oldest[2] then
        retry_after = math.max(0.1, window - (now - tonumber(oldest[2])))
    end
    return {0, 0, tostring(retry_after)}
end

redis.call('ZADD', key, now, member)
redis.call('EXPIRE', key, math.ceil(window) + 5)
local remaining = math.max(0, limit - count - 1)
return {1, remaining, '0'}
"""


@dataclass(frozen=True)
class RateLimitResult:
    """Outcome of a rate-limit check."""

    allowed: bool
    remaining: int
    limit: int
    retry_after_seconds: float = 0.0


class RateLimiter:
    """Sliding-window rate limiter supporting atomic Redis Lua with cooldown-based in-memory fallback."""

    def __init__(
        self,
        redis_url: str = "",
        window_seconds: int = 60,
        redis_cooldown_seconds: float = 30.0,
    ) -> None:
        self.redis_url = redis_url.strip()
        self.window_seconds = max(1, int(window_seconds))
        self.redis_cooldown_seconds = max(1.0, float(redis_cooldown_seconds))
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._redis: Any | None = None
        self._redis_cooldown_until: float = 0.0

    def _get_redis(self) -> Any | None:
        if not self.redis_url or redis_async is None:
            return None
        if time.monotonic() < self._redis_cooldown_until:
            return None
        if self._redis is None:
            self._redis = redis_async.from_url(
                self.redis_url,
                encoding="utf-8",
                decode_responses=True,
                socket_connect_timeout=1.5,
                socket_timeout=1.5,
            )
        return self._redis

    def _check_memory(self, key: str, limit: int) -> RateLimitResult:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(0.1, self.window_seconds - (now - bucket[0]))
                return RateLimitResult(
                    allowed=False,
                    remaining=0,
                    limit=limit,
                    retry_after_seconds=round(retry_after, 2),
                )
            bucket.append(now)
            remaining = max(0, limit - len(bucket))
            return RateLimitResult(allowed=True, remaining=remaining, limit=limit)

    async def _check_redis(self, client: Any, key: str, limit: int) -> RateLimitResult:
        now = time.time()
        cutoff = now - self.window_seconds
        redis_key = f"ratelimit:{key}"
        member = f"{now}:{uuid.uuid4().hex}"

        raw = await client.eval(
            _REDIS_SLIDING_WINDOW_LUA,
            1,
            redis_key,
            str(now),
            str(cutoff),
            str(limit),
            str(self.window_seconds),
            member,
        )
        allowed = bool(int(raw[0]))
        remaining = int(raw[1])
        retry_after = round(float(raw[2]), 2)
        return RateLimitResult(
            allowed=allowed,
            remaining=remaining,
            limit=limit,
            retry_after_seconds=retry_after,
        )

    async def check_and_consume(self, key: str, limit: int) -> RateLimitResult:
        """Check whether key is within its RPM limit and record one request if allowed."""
        effective_limit = max(1, int(limit))
        client = self._get_redis()
        if client is not None:
            try:
                return await self._check_redis(client, key, effective_limit)
            except Exception as exc:
                logger.warning(
                    f"Redis rate limiter unavailable ({exc}); "
                    f"falling back to in-memory for {self.redis_cooldown_seconds:.0f}s."
                )
                self._redis_cooldown_until = time.monotonic() + self.redis_cooldown_seconds
                await self.close()
        return self._check_memory(key, effective_limit)

    async def close(self) -> None:
        """Close underlying Redis connection if open."""
        if self._redis is not None:
            try:
                await self._redis.aclose()
            except Exception:
                pass
            self._redis = None
