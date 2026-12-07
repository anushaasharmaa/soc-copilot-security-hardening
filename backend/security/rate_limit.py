"""
Simple sliding-window rate limiter (fixes F8: no rate limiting).

Each key (for example "llm:alice" or "login-ip:127.0.0.1") keeps the timestamps of its recent
requests. If a key already has `limit` requests inside the last `window` seconds, the request is
refused with HTTP 429 and a Retry-After header.

Limitation, stated honestly for the report: the counters live in this process's memory. With
several worker processes, or after a restart, the counts are not shared. A production deployment
would keep them in Redis (for example with Flask-Limiter's Redis backend).
"""
import functools
import math
import threading
import time
from collections import defaultdict, deque

from flask import current_app, g, jsonify, request


class RateLimiter:
    def __init__(self):
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window: float = 60.0) -> float:
        """Record one request. Return 0 if allowed, else the seconds until a slot frees up."""
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] >= window:
                hits.popleft()
            if len(hits) >= limit:
                return window - (now - hits[0])
            hits.append(now)
            return 0.0

    def reset(self):
        with self._lock:
            self._hits.clear()


def limiter() -> RateLimiter:
    return current_app.extensions["rate_limiter"]


def too_many(retry_after: float):
    from security.audit import audit
    audit("rate_limit.exceeded", outcome="blocked", detail={"path": request.path})
    response = jsonify({"error": "Too many requests. Please wait and try again."})
    response.status_code = 429
    response.headers["Retry-After"] = str(max(1, math.ceil(retry_after)))
    return response


def rate_limited(bucket: str, config_key: str):
    """Limit a route per logged-in user (falls back to client IP). Use *after* @require_auth."""
    def decorator(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            who = getattr(g, "user", None) or request.remote_addr or "unknown"
            wait = limiter().hit(f"{bucket}:{who}", current_app.config[config_key])
            if wait:
                return too_many(wait)
            return view(*args, **kwargs)
        return wrapper
    return decorator
