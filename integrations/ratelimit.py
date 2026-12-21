"""
In-memory per-user rate limiting.

Port of ``checkUserRateLimit`` from ``api/lib/firebase-admin.ts``:
max 10 requests per minute per user UID, evaluated on a sliding window
start (the window resets once it expires, exactly like the TS Map version).
"""
from __future__ import annotations

import math
import threading
import time

WINDOW_SECONDS = 60
MAX_REQUESTS = 10

_lock = threading.Lock()
_records: dict[str, tuple[int, int]] = {}  # uid -> (count, reset_epoch_seconds)


def check_user_rate_limit(uid: str) -> tuple[bool, int]:
    """
    Return ``(allowed, retry_after_seconds)`` for *uid*.

    Consumes one request from the caller's window when allowed.
    """
    now = time.time()
    key = str(uid)

    with _lock:
        record = _records.get(key)
        if record is None or now > record[1]:
            _records[key] = (1, now + WINDOW_SECONDS)
            return True, 0

        count, reset_time = record
        if count >= MAX_REQUESTS:
            retry_after = max(1, math.ceil(reset_time - now))
            return False, retry_after

        _records[key] = (count + 1, reset_time)
        return True, 0
