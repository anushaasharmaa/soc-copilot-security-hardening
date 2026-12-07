"""Users supplied through the USERS_JSON environment variable (hosts with no persistent disk or shell)."""
import json
import os
import secrets

from werkzeug.security import generate_password_hash

from app import create_app


def test_users_json_env_allows_login(tmp_path, monkeypatch):
    password = secrets.token_urlsafe(18)
    monkeypatch.setenv("USERS_JSON", json.dumps(
        {"opsadmin": {"password_hash": generate_password_hash(password), "role": "admin"}}))
    app = create_app({
        "TESTING": True, "SECRET_KEY": secrets.token_hex(32),
        "USERS_FILE": str(tmp_path / "missing-users.json"), "AUDIT_LOG": str(tmp_path / "audit.log"),
    })
    client = app.test_client()
    response = client.post("/auth/login", json={"username": "opsadmin", "password": password})
    assert response.status_code == 200 and response.get_json()["role"] == "admin"
    assert not os.path.exists(tmp_path / "missing-users.json")


def test_bad_users_json_means_no_users(tmp_path, monkeypatch):
    monkeypatch.setenv("USERS_JSON", "{not json")
    app = create_app({"TESTING": True, "SECRET_KEY": secrets.token_hex(32),
                      "USERS_FILE": str(tmp_path / "none.json"), "AUDIT_LOG": str(tmp_path / "a.log")})
    response = app.test_client().post("/auth/login", json={"username": "x", "password": "y" * 12})
    assert response.status_code == 401
