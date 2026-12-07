"""In-memory sliding-window rate limiter for login abuse protection."""

from __future__ import annotations

import math
import threading
import time
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter.

    Suitable for single-process local labs and automated tests. In multi-worker
    or horizontally scaled production deployments, replace with a shared store
    such as Redis so counters remain consistent across workers.
    """

    def __init__(self) -> None:
        self._attempts: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, bucket: deque[float], cutoff: float) -> None:
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def check_and_record(
        self,
        keys: list[str],
        max_attempts: int,
        window_seconds: int,
    ) -> tuple[bool, int]:
        """Verify rate limit across all keys; record attempt only if allowed.

        Returns (allowed, retry_after_seconds).
        """
        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            retry_after = 0
            for key in keys:
                bucket = self._attempts[key]
                self._prune(bucket, cutoff)
                if len(bucket) >= max_attempts:
                    wait_seconds = max(1, math.ceil(bucket[0] + window_seconds - now))
                    retry_after = max(retry_after, wait_seconds)

            if retry_after > 0:
                return False, retry_after

            for key in keys:
                self._attempts[key].append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all recorded attempts (primarily for test isolation)."""
        with self._lock:
            self._attempts.clear()


login_rate_limiter = SlidingWindowRateLimiter()
