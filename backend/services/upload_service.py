"""
Evidence-safe file storage (fixes F9: same-name uploads silently overwrote earlier files).

  * Each upload is stored under a new random name (UUID4) plus its extension, so two uploads can
    never collide and the client never chooses the path on disk.
  * The file is created with O_CREAT | O_EXCL: the operating system refuses to open it if a file of
    that name already exists, so an existing file can never be overwritten.
  * Permissions are 0600 (owner read/write only).
  * A SHA-256 hash is returned and written to the audit log, so the integrity of the evidence can be
    checked later (chain of custody).
"""
import hashlib
import os
import uuid
from datetime import datetime, timezone

from werkzeug.utils import secure_filename

from utils.file_validator import extension_of


def get_human_readable_size(size_in_bytes: float) -> str:
    for unit in ["bytes", "KB", "MB", "GB"]:
        if size_in_bytes < 1024.0:
            return f"{size_in_bytes:.2f} {unit}" if unit != "bytes" else f"{int(size_in_bytes)} {unit}"
        size_in_bytes /= 1024.0
    return f"{size_in_bytes:.2f} TB"


def save_uploaded_file(data: bytes, original_name: str, upload_folder: str) -> dict:
    display_name = secure_filename(original_name) or "upload"
    ext = extension_of(display_name)
    stored_name = f"{uuid.uuid4().hex}.{ext}"

    os.makedirs(upload_folder, mode=0o700, exist_ok=True)
    path = os.path.join(upload_folder, stored_name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)

    return {
        "filename": display_name,
        "stored_as": stored_name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "file_type": ext,
        "file_size": get_human_readable_size(len(data)),
        "upload_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": "uploaded",
    }
