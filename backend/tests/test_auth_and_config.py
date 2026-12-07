"""F1 authentication, F2/F3 debug and binding, F4 CORS, F11 errors, F12 headers, F13 audit."""
import json
import secrets

import pytest

from app import create_app
from security.auth import add_user, load_users, save_users

PROTECTED = [
    ("POST", "/upload"), ("POST", "/parse"), ("POST", "/ioc"),
    ("POST", "/analyze"), ("POST", "/report"), ("GET", "/audit"), ("GET", "/auth/me"),
]


# --- F1: authentication and roles ------------------------------------------------------------

@pytest.mark.parametrize("method,path", PROTECTED)
def test_every_route_requires_login(client, method, path):
    response = client.open(path, method=method)
    assert response.status_code == 401
    assert response.get_json() == {"error": "Authentication required"}


def test_login_success_and_me(client, passwords):
    response = client.post("/auth/login", json={"username": "alice", "password": passwords["analyst"]})
    assert response.status_code == 200
    body = response.get_json()
    assert body["role"] == "analyst" and body["token"]
    me = client.get("/auth/me", headers={"Authorization": f"Bearer {body['token']}"})
    assert me.get_json() == {"username": "alice", "role": "analyst"}


def test_wrong_password_and_unknown_user_look_the_same(client):
    wrong = client.post("/auth/login", json={"username": "alice", "password": "wrong-password-123"})
    unknown = client.post("/auth/login", json={"username": "nobody", "password": "wrong-password-123"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.get_json() == unknown.get_json()


def test_tampered_token_is_rejected(client, analyst_headers):
    token = analyst_headers["Authorization"].split()[1]
    payload, rest = token.split(".", 1)
    # Swap the payload for one claiming admin, keeping the old signature.
    import base64
    forged = base64.urlsafe_b64encode(json.dumps({"u": "alice", "r": "admin"}).encode()).decode().rstrip("=")
    response = client.get("/audit", headers={"Authorization": f"Bearer {forged}.{rest}"})
    assert response.status_code == 401


def test_token_signed_with_another_key_is_rejected(app, client):
    other = create_app({**app.config, "SECRET_KEY": secrets.token_hex(32)})
    with other.app_context():
        from security.auth import issue_token
        token = issue_token("root_admin", "admin")
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_expired_token_is_rejected(app, client, analyst_headers):
    app.config["TOKEN_TTL_SECONDS"] = -1
    assert client.get("/auth/me", headers=analyst_headers).status_code == 401


def test_deleted_user_loses_access_immediately(app, client, analyst_headers):
    with app.app_context():
        users = load_users()
        users.pop("alice")
        save_users(users)
    assert client.get("/auth/me", headers=analyst_headers).status_code == 401


def test_role_change_takes_effect_without_new_login(app, client, passwords, analyst_headers):
    assert client.get("/audit", headers=analyst_headers).status_code == 403
    with app.app_context():
        add_user("alice", passwords["analyst"], "admin")
    assert client.get("/audit", headers=analyst_headers).status_code == 200


def test_analyst_cannot_read_audit_log_but_admin_can(client, analyst_headers, admin_headers):
    assert client.get("/audit", headers=analyst_headers).status_code == 403
    assert client.get("/audit", headers=admin_headers).status_code == 200


def test_login_is_rate_limited(client):
    codes = [client.post("/auth/login", json={"username": "alice", "password": "bad-password-x"}).status_code
             for _ in range(7)]
    assert codes[:5] == [401] * 5
    assert codes[5] == 429
    response = client.post("/auth/login", json={"username": "alice", "password": "bad-password-x"})
    assert int(response.headers["Retry-After"]) >= 1


@pytest.mark.parametrize("username,password,role", [
    ("al", "long-enough-password", "analyst"),          # username too short
    ("bob", "short", "analyst"),                       # password too short
    ("carol", "long-enough-password", "superuser"),     # unknown role
    ("dave123456789", "dave123456789", "analyst"),      # password equals username
])
def test_weak_accounts_are_refused(app, username, password, role):
    with app.app_context(), pytest.raises(ValueError):
        add_user(username, password, role)


def test_users_file_stores_hashes_not_passwords(app, passwords):
    with open(app.config["USERS_FILE"]) as f:
        content = f.read()
    assert passwords["analyst"] not in content
    assert "scrypt:" in content or "pbkdf2:" in content


# --- F2 / F3: configuration ---------------------------------------------------------------------

def test_app_refuses_to_start_without_strong_secret():
    with pytest.raises(RuntimeError):
        create_app({"SECRET_KEY": ""})
    with pytest.raises(RuntimeError):
        create_app({"SECRET_KEY": "short"})


def test_debug_is_off_and_binding_is_local_by_default(app):
    import importlib
    import os
    assert app.debug is False
    saved = {k: os.environ.pop(k, None) for k in ("HOST", "DEBUG")}
    try:
        import config as config_module
        importlib.reload(config_module)
        assert config_module.Config.HOST == "127.0.0.1"
        assert config_module.Config.DEBUG is False
    finally:
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v


def test_debugger_console_not_available(client):
    assert client.get("/console").status_code == 404


# --- F4: CORS ------------------------------------------------------------------------------------

def test_cors_blocks_unknown_origin(client):
    response = client.options("/parse", headers={"Origin": "https://evil.example",
                                                  "Access-Control-Request-Method": "POST"})
    assert "Access-Control-Allow-Origin" not in response.headers


def test_cors_allows_configured_front_end(client):
    response = client.options("/parse", headers={"Origin": "http://localhost:5173",
                                                  "Access-Control-Request-Method": "POST"})
    assert response.headers.get("Access-Control-Allow-Origin") == "http://localhost:5173"


# --- F11: errors -----------------------------------------------------------------------------------

def test_malformed_json_gives_400_not_500(client, analyst_headers):
    response = client.post("/report", data="{not json", headers={**analyst_headers, "Content-Type": "application/json"})
    assert response.status_code == 400


def test_null_body_gives_400_without_python_error_text(client, analyst_headers):
    response = client.post("/analyze", data="null", headers={**analyst_headers, "Content-Type": "application/json"})
    assert response.status_code == 400
    assert "NoneType" not in response.get_data(as_text=True)


def test_missing_llm_key_does_not_leak_configuration_names(client, analyst_headers):
    response = client.post("/ioc", json=[{"message": "x"}], headers=analyst_headers)
    assert response.status_code == 503
    assert "GEMINI_API_KEY" not in response.get_data(as_text=True)


def test_unknown_route_returns_json_404(client):
    response = client.get("/does-not-exist")
    assert response.status_code == 404 and response.get_json() == {"error": "Not Found"}


# --- F12: headers -----------------------------------------------------------------------------------

def test_security_headers_present(client):
    headers = client.get("/").headers
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert headers["Cache-Control"] == "no-store"


# --- F13: audit -------------------------------------------------------------------------------------

def test_login_attempts_are_audited_without_passwords(app, client, passwords):
    client.post("/auth/login", json={"username": "alice", "password": "bad-password-x"})
    client.post("/auth/login", json={"username": "alice", "password": passwords["analyst"]})
    with open(app.config["AUDIT_LOG"]) as f:
        text = f.read()
    entries = [json.loads(line) for line in text.splitlines()]
    assert [e["outcome"] for e in entries if e["action"] == "auth.login"] == ["failure", "success"]
    assert passwords["analyst"] not in text and "bad-password-x" not in text
