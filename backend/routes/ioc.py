from flask import Blueprint, jsonify, request

from security.audit import audit
from security.auth import require_auth
from security.rate_limit import rate_limited
from services.gemini_service import extract_iocs_from_logs

ioc_bp = Blueprint("ioc", __name__)


@ioc_bp.route("/ioc", methods=["POST"])
@require_auth("analyst", "admin")
@rate_limited("llm", "RATE_LIMIT_LLM")
def get_iocs():
    parsed_logs = request.get_json(silent=True)
    if parsed_logs is None:
        return jsonify({"error": "Request body must be valid JSON"}), 400

    iocs = extract_iocs_from_logs(parsed_logs)  # InputError / LLM errors handled centrally in app.py
    audit("ioc.extract", detail={"counts": {k: len(v) for k, v in iocs.items()}})
    return jsonify(iocs), 200
