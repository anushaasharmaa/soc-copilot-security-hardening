"""
Append-only audit log (fixes F13: no record of who did what).

Every security-relevant action is written as one JSON object per line to data/audit.log:
time (UTC), user, role, client IP, action, outcome, and a small detail object (for uploads:
the SHA-256 hash and stored file name). JSON lines are easy to grep and to ship to a SIEM.

The log never contains passwords, tokens or the content of uploaded logs.
"""
import json
import os
import threading
from datetime import datetime, timezone

from flask import current_app, g, has_request_context, request

_lock = threading.Lock()


def audit(action: str, outcome: str = "success", detail: dict | None = None, user: str | None = None) -> None:
    entry = {
        "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "action": action,
        "outcome": outcome,
        "user": user or (getattr(g, "user", None) if has_request_context() else None),
        "role": getattr(g, "role", None) if has_request_context() else None,
        "ip": request.remote_addr if has_request_context() else None,
        "detail": detail or {},
    }
    path = current_app.config["AUDIT_LOG"]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    line = json.dumps(entry, ensure_ascii=True)  # ASCII-only: a log line can't smuggle control characters
    with _lock:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(line + "\n")


def read_recent(limit: int = 200) -> list[dict]:
    path = current_app.config["AUDIT_LOG"]
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        lines = f.readlines()[-limit:]
    return [json.loads(line) for line in lines if line.strip()]
