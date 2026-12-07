from flask import Blueprint, jsonify, request

from security.audit import audit
from security.auth import require_auth
from security.rate_limit import rate_limited
from services.gemini_service import extract_iocs_from_logs
from services.llm_client import LLMFailure
from services.threat_analysis_service import analyze_threats

analyze_bp = Blueprint("analyze", __name__)


@analyze_bp.route("/analyze", methods=["POST"])
@require_auth("analyst", "admin")
@rate_limited("llm", "RATE_LIMIT_LLM")
def threat_analysis():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    if "logs" not in payload:
        return jsonify({"error": "Missing required field 'logs'"}), 400

    logs = payload["logs"]
    iocs = payload.get("iocs")
    if not isinstance(iocs, dict):
        try:
            iocs = extract_iocs_from_logs(logs)
        except LLMFailure:  # analysis can still run without IOCs
            iocs = {"ips": [], "domains": [], "urls": [], "emails": [], "hashes": [], "cves": []}

    analysis = analyze_threats(logs, iocs)
    audit("threat.analyze", detail={
        "severity": analysis["severity"],
        "risk_score": analysis["risk_score"],
        "prompt_injection_suspected": analysis["prompt_injection_suspected"],
    })
    return jsonify(analysis), 200
