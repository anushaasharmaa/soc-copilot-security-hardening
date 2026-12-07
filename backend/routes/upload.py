from flask import Blueprint, current_app, jsonify, request

from security.audit import audit
from security.auth import require_auth
from security.rate_limit import rate_limited
from services.upload_service import save_uploaded_file
from utils.file_validator import validate_content, validate_file

upload_bp = Blueprint("upload", __name__)


@upload_bp.route("/upload", methods=["POST"])
@require_auth("analyst", "admin")
@rate_limited("default", "RATE_LIMIT_DEFAULT")
def upload_file():
    file = request.files.get("file")
    ok, error = validate_file(file)
    if not ok:
        audit("upload", outcome="rejected", detail={"reason": error})
        return jsonify({"error": error}), 400

    data = file.read()
    ok, error, _ = validate_content(data, file.filename)
    if not ok:
        audit("upload", outcome="rejected", detail={"reason": error})
        return jsonify({"error": error}), 400

    metadata = save_uploaded_file(data, file.filename, current_app.config["UPLOAD_FOLDER"])
    audit("upload", detail={k: metadata[k] for k in ("filename", "stored_as", "sha256", "file_size")})
    return jsonify(metadata), 200
