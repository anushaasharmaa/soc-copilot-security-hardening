"""
Shared test fixtures. Every test gets a fresh app with its own temporary users file, audit log and
upload folder, and test accounts with random passwords generated at run time (no credentials are
stored in the repository).
"""
import secrets

import pytest

from app import create_app
from security.auth import add_user


@pytest.fixture
def passwords():
    return {"analyst": secrets.token_urlsafe(18), "admin": secrets.token_urlsafe(18)}


@pytest.fixture
def app(tmp_path, passwords):
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": secrets.token_hex(32),
        "GEMINI_API_KEY": "",
        "USERS_FILE": str(tmp_path / "users.json"),
        "AUDIT_LOG": str(tmp_path / "audit.log"),
        "UPLOAD_FOLDER": str(tmp_path / "uploads"),
        "MAX_CONTENT_LENGTH": 256 * 1024,  # small limit keeps the size test fast
        "RATE_LIMIT_LOGIN": 5,
        "RATE_LIMIT_LLM": 100,
        "RATE_LIMIT_DEFAULT": 100,
        "ALLOWED_ORIGINS": ["http://localhost:5173"],
    })
    with app.app_context():
        add_user("alice", passwords["analyst"], "analyst")
        add_user("root_admin", passwords["admin"], "admin")
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def _login(client, username, password):
    response = client.post("/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.get_json()
    return response.get_json()["token"]


@pytest.fixture
def analyst_headers(client, passwords):
    return {"Authorization": f"Bearer {_login(client, 'alice', passwords['analyst'])}"}


@pytest.fixture
def admin_headers(client, passwords):
    return {"Authorization": f"Bearer {_login(client, 'root_admin', passwords['admin'])}"}


@pytest.fixture
def fake_llm(monkeypatch):
    """Replace the Gemini call in every service with a function the test controls."""
    holder = {"response": {}, "prompts": []}

    def fake_generate_json(prompt):
        holder["prompts"].append(prompt)
        return holder["response"]

    for module in ("services.gemini_service", "services.threat_analysis_service", "services.report_service"):
        monkeypatch.setattr(f"{module}.generate_json", fake_generate_json)
    return holder
