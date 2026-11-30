import time
from collections import defaultdict, deque
from threading import Lock

from app.config import POLICY


class RateLimiter:
    """Sliding-window rate limiter: at most `limit` requests per client
    in any `window_seconds` stretch of time."""

    def __init__(self, limit: int, window_seconds: int = 60):
        self.limit = limit
        self.window = window_seconds
        # client id -> timestamps of their recent requests.
        # deque = a list that's fast to remove from the front.
        self.hits: dict[str, deque] = defaultdict(deque)
        # FastAPI handles requests on multiple threads at once. Without a lock,
        # two requests could both read "19 hits", both get allowed, and the
        # client sneaks past the limit. That bug is called a race condition.
        self.lock = Lock()

    def allow(self, client_id: str) -> tuple[bool, int]:
        """Returns (allowed?, seconds until they can retry)."""
        # monotonic() is a clock that never jumps backward
        # (unlike wall-clock time, which changes with daylight saving etc.)
        now = time.monotonic()
        with self.lock:
            timestamps = self.hits[client_id]

            # Slide the window: drop requests older than 60 seconds
            while timestamps and now - timestamps[0] >= self.window:
                timestamps.popleft()

            if len(timestamps) >= self.limit:
                # Oldest request in the window decides when a slot frees up
                retry_after = int(self.window - (now - timestamps[0])) + 1
                return False, retry_after

            timestamps.append(now)
            return True, 0


limiter = RateLimiter(limit=POLICY.rate_limit.requests_per_minute)