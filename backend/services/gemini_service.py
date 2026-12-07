"""
IOC (indicator of compromise) extraction with Gemini, plus checks on what the model returns.

Security changes:
  * Logs are size-checked and wrapped as untrusted data (security/llm_guard.py).
  * Grounding check: an IOC is kept only if it really appears in the submitted logs and has a valid
    format (real IP address, 32/40/64-hex hash, CVE-YYYY-NNNN...). The model can therefore not
    invent indicators, and injected text cannot make it report fake ones that are not in the data.
"""
import ipaddress
import json
import re

from flask import current_app

from security.llm_guard import render_prompt, sanitize_events
from services.llm_client import generate_json, load_prompt

IOC_KEYS = ("ips", "domains", "urls", "emails", "hashes", "cves")

_VALIDATORS = {
    "domains": re.compile(r"^(?=.{4,253}$)([a-z0-9](-?[a-z0-9])*\.)+[a-z]{2,63}$", re.IGNORECASE),
    "urls": re.compile(r"^(https?|ftp)://[^\s]{3,2000}$", re.IGNORECASE),
    "emails": re.compile(r"^[^@\s]{1,64}@[^@\s]{3,255}$"),
    "hashes": re.compile(r"^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$", re.IGNORECASE),
    "cves": re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE),
}


def _valid(kind: str, value: str) -> bool:
    if kind == "ips":
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False
    return bool(_VALIDATORS[kind].match(value))


def ground_iocs(result: dict, logs: list[dict]) -> dict:
    haystack = json.dumps(logs, ensure_ascii=False).lower()
    grounded = {}
    for kind in IOC_KEYS:
        values = result.get(kind) if isinstance(result.get(kind), list) else []
        kept = []
        for value in values[:200]:
            value = str(value).strip()
            if value and _valid(kind, value) and value.lower() in haystack and value not in kept:
                kept.append(value)
        grounded[kind] = kept
    return grounded


def extract_iocs_from_logs(parsed_logs) -> dict:
    cfg = current_app.config
    logs = sanitize_events(parsed_logs, cfg["MAX_EVENTS"], cfg["MAX_FIELD_CHARS"])
    prompt = render_prompt(load_prompt("ioc_prompt.txt"), logs=logs)
    return ground_iocs(generate_json(prompt), logs)
