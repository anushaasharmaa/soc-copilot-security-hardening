"""
Incident report generation with Gemini.

Security changes:
  * Report ID and timestamp are made by the server, not the model, using a cryptographic random
    source (fixes F14: random.randint gave only 9,000 predictable IDs per day).
  * Inputs are size-checked and wrapped as untrusted data; placeholders are filled in one pass.
  * Severity and risk score come from the (already guarded) analysis, so the report cannot quietly
    downgrade an incident; the model only writes the narrative fields.
  * Every field of the model's answer is type-checked and length-capped.
"""
import secrets
from datetime import datetime, timezone

from flask import current_app

from security.llm_guard import SEVERITIES, detect_injection, render_prompt, sanitize_events, sanitize_object
from services.gemini_service import IOC_KEYS, ground_iocs
from services.llm_client import generate_json, load_prompt


def _str(value, limit=4000) -> str:
    return str(value if value is not None else "")[:limit]


def _str_list(value, limit_items=30, limit_chars=500) -> list[str]:
    if not isinstance(value, list):
        return []
    return [_str(v, limit_chars) for v in value if v is not None][:limit_items]


def new_report_id() -> str:
    return f"IR-{datetime.now(timezone.utc):%Y%m%d}-{secrets.token_hex(4).upper()}"


def generate_incident_report(analysis_data: dict, logs=None) -> dict:
    cfg = current_app.config
    analysis = sanitize_object(analysis_data, cfg["MAX_FIELD_CHARS"])
    logs_data = sanitize_events(logs, cfg["MAX_EVENTS"], cfg["MAX_FIELD_CHARS"]) if logs else []

    prompt = render_prompt(load_prompt("report_prompt.txt"), analysis=analysis, logs=logs_data)
    result = generate_json(prompt)

    severity = str(analysis.get("severity", "Medium")).capitalize()
    severity = severity if severity in SEVERITIES else "Medium"
    try:
        risk_score = max(0, min(100, int(analysis.get("risk_score", 0))))
    except (TypeError, ValueError):
        risk_score = 0

    iocs_raw = result.get("indicators_of_compromise")
    if logs_data:
        iocs = ground_iocs(iocs_raw if isinstance(iocs_raw, dict) else {}, logs_data)
    else:
        iocs = {k: [] for k in IOC_KEYS}

    mitre = result.get("mitre_attack_mapping") if isinstance(result.get("mitre_attack_mapping"), dict) else {}
    timeline = []
    for item in (result.get("timeline") if isinstance(result.get("timeline"), list) else [])[:50]:
        if isinstance(item, dict):
            timeline.append({"timestamp": _str(item.get("timestamp"), 100), "event": _str(item.get("event"), 500)})

    injection = detect_injection(logs_data) if logs_data else []
    notes = _str(result.get("analyst_notes"))
    if injection or analysis.get("prompt_injection_suspected"):
        notes = ("[Guardrail] Prompt-injection text was found in the source logs; verify this report "
                 "against the raw evidence before acting on it. " + notes)

    return {
        "report_id": new_report_id(),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "executive_summary": _str(result.get("executive_summary"), 2000),
        "technical_summary": _str(result.get("technical_summary")),
        "indicators_of_compromise": iocs,
        "mitre_attack_mapping": {
            "tactic": _str(mitre.get("tactic", analysis.get("tactic", "N/A")), 200),
            "technique": _str(mitre.get("technique", analysis.get("technique", "N/A")), 200),
            "technique_id": _str(mitre.get("technique_id", analysis.get("mitre_attack", "N/A")), 200),
            "description": _str(mitre.get("description"), 1000),
        },
        "risk_score": risk_score,
        "severity": severity,
        "timeline": timeline,
        "recommended_containment": _str_list(result.get("recommended_containment")),
        "recovery_steps": _str_list(result.get("recovery_steps")),
        "analyst_notes": notes,
        "requires_human_review": bool(injection or analysis.get("requires_human_review")),
    }
