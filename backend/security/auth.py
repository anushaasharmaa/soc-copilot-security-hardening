"""
Authentication and role-based access control (fixes F1: no authentication).

How it works
  1. Users live in a JSON file (data/users.json, git-ignored). Passwords are never stored,
     only salted hashes made by Werkzeug (scrypt by default).
  2. POST /auth/login checks the password and returns a signed, time-limited token.
     The token is signed with SECRET_KEY using itsdangerous (HMAC-SHA256 over the payload plus a
     timestamp), so a client cannot change the username or role inside it without breaking the signature.
  3. Every protected route uses @require_auth(...). It reads "Authorization: Bearer <token>",
     checks the signature and age, re-reads the user from the users file (so deleting a user or
     changing a role takes effect immediately), and checks the role.

Why a header token and not a cookie: the browser never sends it automatically, so cross-site
request forgery (CSRF) is not possible. The trade-off is that the front end must keep the token
safe from XSS; it is held in sessionStorage, which is cleared when the tab closes.
"""
import functools
import hashlib
import json
import os
import re
import threading

from flask import current_app, g, jsonify, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

ROLES = ("analyst", "admin")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MIN_PASSWORD_LENGTH = 12
# Bandit B105 false positive: the salt is a public namespace label for itsdangerous, not a secret.
_TOKEN_SALT = "soc-copilot-auth-v1"  # nosec B105
_file_lock = threading.Lock()

# A real hash used when the username does not exist, so a failed login takes the same time
# whether or not the user exists (stops username enumeration by timing).
_DUMMY_HASH = generate_password_hash("not-a-real-password-used-for-timing-only")


# --- User store --------------------------------------------------------------------------------

def _users_file() -> str:
    return current_app.config["USERS_FILE"]


def load_users(path: str | None = None) -> dict:
    """Users come from the users file; if there is none, from the USERS_JSON environment variable.

    USERS_JSON is for hosts without a persistent disk or shell (e.g. Render free tier). It holds only
    password *hashes* (make them with `python manage_users.py hash <name> --role <role>`), never passwords.
    """
    path = path or _users_file()
    if not os.path.exists(path):
        try:
            users = json.loads(os.environ.get("USERS_JSON", "") or "{}")
        except json.JSONDecodeError:
            return {}
        return users if isinstance(users, dict) else {}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_users(users: dict, path: str | None = None) -> None:
    path = path or _users_file()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    # Owner read/write only: the file holds password hashes.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)
    os.replace(tmp, path)


def validate_new_user(username: str, password: str, role: str) -> None:
    if not USERNAME_RE.match(username or ""):
        raise ValueError("Username must be 3-32 characters: letters, digits, '.', '_' or '-'.")
    if role not in ROLES:
        raise ValueError(f"Role must be one of: {', '.join(ROLES)}.")
    if len(password or "") < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    if password.lower() == username.lower():
        raise ValueError("Password must not equal the username.")


def add_user(username: str, password: str, role: str, path: str | None = None) -> None:
    validate_new_user(username, password, role)
    with _file_lock:
        users = load_users(path)
        users[username] = {"password_hash": generate_password_hash(password), "role": role}
        save_users(users, path)


def verify_credentials(username: str, password: str) -> dict | None:
    """Return {'username', 'role'} if the password is right, else None."""
    user = load_users().get(username or "")
    stored_hash = user["password_hash"] if user else _DUMMY_HASH
    password_ok = check_password_hash(stored_hash, password or "")
    if user and password_ok:
        return {"username": username, "role": user["role"]}
    return None


# --- Tokens ------------------------------------------------------------------------------------

def _serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(
        current_app.config["SECRET_KEY"], salt=_TOKEN_SALT,
        signer_kwargs={"digest_method": hashlib.sha256},
    )


def issue_token(username: str, role: str) -> str:
    return _serializer().dumps({"u": username, "r": role})


def read_token(token: str) -> dict | None:
    try:
        data = _serializer().loads(token, max_age=current_app.config["TOKEN_TTL_SECONDS"])
    except (SignatureExpired, BadSignature):
        return None
    if not isinstance(data, dict) or "u" not in data:
        return None
    # Re-check the user still exists and use the *current* role, not the one in the token.
    user = load_users().get(data["u"])
    if not user:
        return None
    return {"username": data["u"], "role": user["role"]}


# --- Route decorator --------------------------------------------------------------------------

def require_auth(*allowed_roles: str):
    """Protect a route. With no roles given, any logged-in user is allowed."""
    def decorator(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            from security.audit import audit  # local import avoids a circular import

            header = request.headers.get("Authorization", "")
            token = header[7:].strip() if header.startswith("Bearer ") else ""
            identity = read_token(token) if token else None
            if identity is None:
                audit("auth.denied", outcome="unauthenticated", detail={"path": request.path})
                return jsonify({"error": "Authentication required"}), 401
            g.user = identity["username"]
            g.role = identity["role"]
            if allowed_roles and g.role not in allowed_roles:
                audit("auth.denied", outcome="forbidden", detail={"path": request.path})
                return jsonify({"error": "You do not have permission for this action"}), 403
            return view(*args, **kwargs)
        return wrapper
    return decorator
