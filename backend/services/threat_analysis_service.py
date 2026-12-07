"""
Threat analysis with Gemini, wrapped in prompt-injection guardrails (see security/llm_guard.py).

Order of operations:
  1. size-check the logs and IOCs,
  2. run the deterministic injection detector on the raw data,
  3. send the wrapped data to the model,
  4. force the answer into the schema, then apply the guardrail (severity floor + human review).
"""
from flask import current_app

from security.llm_guard import (
    apply_injection_guardrail, detect_injection, enforce_analysis_schema,
    render_prompt, sanitize_events, sanitize_object,
)
from services.llm_client import generate_json, load_prompt


def analyze_threats(parsed_logs, extracted_iocs) -> dict:
    cfg = current_app.config
    logs = sanitize_events(parsed_logs, cfg["MAX_EVENTS"], cfg["MAX_FIELD_CHARS"])
    iocs = sanitize_object(extracted_iocs or {}, cfg["MAX_FIELD_CHARS"])

    indicators = detect_injection(logs)
    prompt = render_prompt(load_prompt("threat_prompt.txt"), logs=logs, iocs=iocs)
    analysis = enforce_analysis_schema(generate_json(prompt))
    return apply_injection_guardrail(analysis, indicators)
