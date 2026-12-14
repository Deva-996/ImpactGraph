"""Request guards: bounded concurrency for CPU-heavy endpoints and a request-body size cap for uploads."""
from __future__ import annotations

import os
import threading
from contextlib import contextmanager

from fastapi import HTTPException

MAX_CONCURRENT_HEAVY = int(os.environ.get("IMPACTGRAPH_MAX_HEAVY", "2"))
MAX_UPLOAD_BYTES = int(os.environ.get("IMPACTGRAPH_MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
_sem = threading.BoundedSemaphore(MAX_CONCURRENT_HEAVY)


@contextmanager
def heavy():
    """Allow at most MAX_CONCURRENT_HEAVY simulation-class requests at once; others get HTTP 429 instead of piling up."""
    if not _sem.acquire(blocking=False):
        raise HTTPException(429, "Server is busy running other simulations; retry shortly.")
    try:
        yield
    finally:
        _sem.release()
