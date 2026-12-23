"""backend/app/core/ratelimit.py - in-process sliding-window rate limiter (section 5.0.1)."""
import math
from collections import deque
from dataclasses import dataclass

from .clock import utc_now


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    retry_after: int


class SlidingWindowLimiter:
    """In-process sliding window rate limiter keyed by (bucket, subject)."""

    def __init__(self) -> None:
        self._hits: dict[tuple[str, str], deque[float]] = {}

    def check(self, bucket: str, subject: str, limit_per_min: int) -> RateLimitResult:
        now = utc_now().timestamp()
        window = 60.0
        cutoff = now - window
        key = (bucket, subject)
        q = self._hits.setdefault(key, deque())
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= limit_per_min:
            wait = max(1, math.ceil(q[0] + window - now))
            return RateLimitResult(allowed=False, retry_after=wait)
        q.append(now)
        return RateLimitResult(allowed=True, retry_after=0)
