from flask import Blueprint, current_app, jsonify, request

from security.audit import audit
from security.auth import require_auth
from security.rate_limit import rate_limited
from services.parser_service import parse_log_file
from utils.file_validator import validate_content, validate_file

parser_bp = Blueprint("parser", __name__)


@parser_bp.route("/parse", methods=["POST"])
@require_auth("analyst", "admin")
@rate_limited("default", "RATE_LIMIT_DEFAULT")
def parse_log():
    file = request.files.get("file")
    ok, error = validate_file(file)
    if not ok:
        return jsonify({"error": error}), 400

    ok, error, content = validate_content(file.read(), file.filename)
    if not ok:
        return jsonify({"error": error}), 400

    events = parse_log_file(content, file.filename)
    limit = current_app.config["MAX_EVENTS"]
    if len(events) > limit:
        # Refuse rather than silently drop events: a SOC tool must not hide part of the evidence.
        return jsonify({"error": f"The file has {len(events)} events; the limit is {limit}. Split the file."}), 400

    audit("parse", detail={"filename": file.filename[:100], "events": len(events)})
    return jsonify(events), 200
