from flask import Blueprint, jsonify, request

from security.audit import audit
from security.auth import require_auth
from security.rate_limit import rate_limited
from services.report_service import generate_incident_report

report_bp = Blueprint("report", __name__)


@report_bp.route("/report", methods=["POST"])
@require_auth("analyst", "admin")
@rate_limited("llm", "RATE_LIMIT_LLM")
def create_report():
    payload = request.get_json(silent=True)  # malformed JSON -> None -> 400 (was a 500, finding F11a)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    analysis = payload.get("analysis")
    if not isinstance(analysis, dict):
        return jsonify({"error": "Field 'analysis' must be a JSON object"}), 400
    logs = payload.get("logs")
    if logs is not None and not isinstance(logs, list):
        return jsonify({"error": "Field 'logs' must be a JSON list"}), 400

    report = generate_incident_report(analysis, logs)
    audit("report.generate", detail={"report_id": report["report_id"], "severity": report["severity"]})
    return jsonify(report), 200
