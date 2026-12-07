"""
One place that talks to the language model. The three services (IOC, threat analysis, report) used to
repeat this code; keeping it here means the system instruction and JSON handling are applied the same
way everywhere, and tests can replace generate_json() with a fake so no real model is called.

Two providers:
  * gemini  (default) - Google Gemini API, needs GEMINI_API_KEY.
  * ollama            - a local model served by Ollama (free; log data never leaves the machine).
                        Set LLM_PROVIDER=ollama and optionally OLLAMA_MODEL / OLLAMA_URL.
"""
import json
import logging
import os
import urllib.error
import urllib.request

from flask import current_app

from security.llm_guard import SYSTEM_INSTRUCTION

logger = logging.getLogger(__name__)


class LLMNotConfigured(RuntimeError):
    """No usable model is configured (the route answers 503)."""


class LLMFailure(RuntimeError):
    """The model call failed or returned something that is not JSON (the route answers 502)."""


def _parse_json(text: str) -> dict:
    text = (text or "").strip()
    if text.startswith("```"):
        text = text.strip("`")
        text = text[4:] if text.lower().startswith("json") else text
    try:
        result = json.loads(text)
    except json.JSONDecodeError as exc:
        logger.warning("Model returned non-JSON output")
        raise LLMFailure("model returned invalid JSON") from exc
    if not isinstance(result, dict):
        raise LLMFailure("model returned JSON that is not an object")
    return result


def _gemini(prompt: str, cfg) -> str:
    if not cfg.get("GEMINI_API_KEY"):
        raise LLMNotConfigured("GEMINI_API_KEY is not set")
    import google.generativeai as genai  # imported lazily so tests never need network access

    genai.configure(api_key=cfg["GEMINI_API_KEY"])
    model = genai.GenerativeModel(
        model_name=cfg["GEMINI_MODEL"],
        system_instruction=SYSTEM_INSTRUCTION,
        generation_config={"response_mime_type": "application/json"},
    )
    response = model.generate_content(prompt, request_options={"timeout": 60})
    return response.text


def _ollama(prompt: str, cfg, system: str | None = SYSTEM_INSTRUCTION) -> str:
    url = cfg.get("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    if not url.startswith(("http://", "https://")):  # never let config point urllib at file:// etc.
        raise LLMNotConfigured("OLLAMA_URL must start with http:// or https://")
    messages = ([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": prompt}]
    body = json.dumps({
        "model": cfg.get("OLLAMA_MODEL", "qwen2.5-coder:3b"),
        "messages": messages,
        "format": "json",
        "stream": False,
        "options": {"temperature": 0},
    }).encode()
    request = urllib.request.Request(f"{url}/api/chat", data=body, headers={"Content-Type": "application/json"})
    try:
        # Bandit B310 is satisfied by the http/https scheme check at the top of this function.
        with urllib.request.urlopen(request, timeout=120) as response:  # nosec B310
            return json.load(response)["message"]["content"]
    except urllib.error.URLError as exc:
        raise LLMNotConfigured("Ollama is not reachable") from exc


def generate_json(prompt: str) -> dict:
    cfg = current_app.config
    provider = cfg.get("LLM_PROVIDER", "gemini").lower()
    try:
        if provider == "ollama":
            text = _ollama(prompt, cfg)
        elif provider == "gemini":
            text = _gemini(prompt, cfg)
        else:
            raise LLMNotConfigured(f"Unknown LLM_PROVIDER '{provider}'")
    except (LLMNotConfigured, LLMFailure):
        raise
    except Exception as exc:  # network errors, safety blocks, quota errors
        logger.exception("Model call failed")
        raise LLMFailure("model call failed") from exc
    return _parse_json(text)


def load_prompt(name: str) -> str:
    path = os.path.join(os.path.dirname(__file__), "..", "prompts", name)
    with open(path, "r", encoding="utf-8") as f:
        return f.read()
