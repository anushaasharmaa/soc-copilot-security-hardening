"""F7 size limits, F8 rate limiting, F9 overwrite, F10 content checks, plus the controls that already worked."""
import hashlib
import io
import json
import os

PNG_BYTES = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + b"\x00" * 64
SSH_LOG = b"Jan 10 10:00:01 web sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n"


def upload(client, headers, data: bytes, name: str, path="/upload"):
    return client.post(path, data={"file": (io.BytesIO(data), name)}, headers=headers,
                       content_type="multipart/form-data")


def test_valid_upload_returns_hash_and_random_name(client, analyst_headers):
    response = upload(client, analyst_headers, SSH_LOG, "auth.txt")
    body = response.get_json()
    assert response.status_code == 200
    assert body["sha256"] == hashlib.sha256(SSH_LOG).hexdigest()
    assert body["stored_as"] != "auth.txt" and body["stored_as"].endswith(".txt")


def test_oversized_upload_rejected_with_413(client, analyst_headers):
    response = upload(client, analyst_headers, b"A" * (300 * 1024), "big.txt")
    assert response.status_code == 413
    assert "too large" in response.get_json()["error"]


def test_binary_file_renamed_txt_is_rejected(client, analyst_headers):
    response = upload(client, analyst_headers, PNG_BYTES, "image.txt")
    assert response.status_code == 400
    assert "binary" in response.get_json()["error"]


def test_non_utf8_text_is_rejected(client, analyst_headers):
    assert upload(client, analyst_headers, b"caf\xe9 log line\n", "latin1.txt").status_code == 400


def test_invalid_json_file_is_rejected(client, analyst_headers):
    assert upload(client, analyst_headers, b"{not json", "events.json").status_code == 400


def test_same_name_uploads_never_overwrite(app, client, analyst_headers):
    first = upload(client, analyst_headers, b"ORIGINAL EVIDENCE\n", "case-001.txt").get_json()
    second = upload(client, analyst_headers, b"TAMPERED\n", "case-001.txt").get_json()
    assert first["stored_as"] != second["stored_as"]
    folder = app.config["UPLOAD_FOLDER"]
    with open(os.path.join(folder, first["stored_as"]), "rb") as f:
        assert f.read() == b"ORIGINAL EVIDENCE\n"
    with open(os.path.join(folder, second["stored_as"]), "rb") as f:
        assert f.read() == b"TAMPERED\n"


def test_stored_files_are_owner_only(app, client, analyst_headers):
    stored = upload(client, analyst_headers, SSH_LOG, "auth.txt").get_json()["stored_as"]
    mode = os.stat(os.path.join(app.config["UPLOAD_FOLDER"], stored)).st_mode & 0o777
    assert mode == 0o600


def test_path_traversal_filename_stays_in_upload_folder(app, client, analyst_headers, tmp_path):
    response = upload(client, analyst_headers, SSH_LOG, "../../../escape.txt")
    assert response.status_code == 200
    assert not (tmp_path / "escape.txt").exists()
    assert os.listdir(app.config["UPLOAD_FOLDER"]) == [response.get_json()["stored_as"]]


def test_disallowed_extension_rejected(client, analyst_headers):
    assert upload(client, analyst_headers, b"print(1)\n", "shell.py").status_code == 400


def test_upload_is_audited_with_hash_and_user(app, client, analyst_headers):
    body = upload(client, analyst_headers, SSH_LOG, "auth.txt").get_json()
    with open(app.config["AUDIT_LOG"]) as f:
        entries = [json.loads(line) for line in f]
    entry = next(e for e in entries if e["action"] == "upload" and e["outcome"] == "success")
    assert entry["user"] == "alice" and entry["detail"]["sha256"] == body["sha256"]


def test_parse_still_works_for_authorised_user(client, analyst_headers):
    response = upload(client, analyst_headers, SSH_LOG, "auth.txt", path="/parse")
    assert response.status_code == 200
    event = response.get_json()[0]
    assert event["source_ip"] == "203.0.113.9" and event["username"] == "root"


def test_parse_refuses_more_events_than_limit(app, client, analyst_headers):
    app.config["MAX_EVENTS"] = 3
    response = upload(client, analyst_headers, SSH_LOG * 5, "many.txt", path="/parse")
    assert response.status_code == 400


def test_rate_limit_returns_429(app, client, analyst_headers):
    app.config["RATE_LIMIT_DEFAULT"] = 3
    codes = [upload(client, analyst_headers, SSH_LOG, "a.txt", path="/parse").status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]


def test_rate_limit_is_per_user(app, client, analyst_headers, admin_headers):
    app.config["RATE_LIMIT_DEFAULT"] = 1
    assert upload(client, analyst_headers, SSH_LOG, "a.txt", path="/parse").status_code == 200
    assert upload(client, analyst_headers, SSH_LOG, "a.txt", path="/parse").status_code == 429
    assert upload(client, admin_headers, SSH_LOG, "a.txt", path="/parse").status_code == 200
