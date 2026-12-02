import threading
import time
from collections import deque


class RateLimiter:
    def __init__(self, max_calls: int, per_seconds: float):
        self.max_calls = max_calls
        self.per_seconds = per_seconds
        self._hits = {}
        self._lock = threading.Lock()

    def hit(self, key: str, now: float = None) -> int:
        """Count one call. Returns 0 if allowed, else the seconds to wait."""
        now = time.monotonic() if now is None else now
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and now - q[0] >= self.per_seconds:
                q.popleft()

            if len(q) >= self.max_calls:
                return max(1, int(self.per_seconds - (now - q[0])) + 1)

            q.append(now)

            # housekeeping so the dictionary cannot grow forever
            if len(self._hits) > 10000:
                for k in [k for k, v in self._hits.items() if not v or now - v[-1] >= self.per_seconds]:
                    del self._hits[k]
            return 0
