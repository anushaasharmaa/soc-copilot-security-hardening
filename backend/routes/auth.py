from flask import Blueprint, current_app, g, jsonify, request

from security.audit import audit, read_recent
from security.auth import issue_token, require_auth, verify_credentials
from security.rate_limit import limiter, too_many

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/auth/login", methods=["POST"])
def login():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    username = str(payload.get("username", ""))[:64]
    password = str(payload.get("password", ""))[:256]

    # Brute-force protection: limit attempts per client IP *and* per username, so an attacker
    # can't spread guesses for one account across many IPs or many accounts from one IP.
    per_minute = current_app.config["RATE_LIMIT_LOGIN"]
    for key in (f"login-ip:{request.remote_addr}", f"login-user:{username.lower()}"):
        wait = limiter().hit(key, per_minute)
        if wait:
            return too_many(wait)

    identity = verify_credentials(username, password)
    if identity is None:
        audit("auth.login", outcome="failure", user=username or None)
        # Same message whether the user exists or not (no username enumeration).
        return jsonify({"error": "Invalid username or password"}), 401

    g.user, g.role = identity["username"], identity["role"]
    audit("auth.login")
    return jsonify({
        "token": issue_token(identity["username"], identity["role"]),
        "username": identity["username"],
        "role": identity["role"],
        "expires_in": current_app.config["TOKEN_TTL_SECONDS"],
    }), 200


@auth_bp.route("/auth/me", methods=["GET"])
@require_auth()
def me():
    return jsonify({"username": g.user, "role": g.role}), 200


@auth_bp.route("/audit", methods=["GET"])
@require_auth("admin")
def audit_log():
    try:
        limit = max(1, min(1000, int(request.args.get("limit", "200"))))
    except ValueError:
        limit = 200
    audit("audit.read")
    return jsonify(read_recent(limit)), 200
