"""
Application settings, read from environment variables (or a git-ignored .env file).

Security choices (see evidence/baseline/BASELINE.md for the findings they address):
  * DEBUG is OFF unless explicitly enabled (F2: Werkzeug debugger console).
  * The server binds to 127.0.0.1 unless HOST is set (F3: exposed on all interfaces).
  * SECRET_KEY has no default; the app refuses to start without it (fail closed).
  * CORS is limited to the origins listed in ALLOWED_ORIGINS (F4: wildcard CORS).
  * Upload size and the amount of log data sent to the LLM are capped (F7: no size limits).
"""
import os
from dotenv import load_dotenv

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.abspath(os.path.join(BACKEND_DIR, "..", "data"))

# Load root-level or local .env file (both are git-ignored)
load_dotenv(dotenv_path=os.path.join(BACKEND_DIR, "../.env"))
load_dotenv()


def _bool(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in ("true", "1", "yes")


def _list(name: str, default: str) -> list[str]:
    return [item.strip() for item in os.getenv(name, default).split(",") if item.strip()]


class Config:
    # --- Server ---------------------------------------------------------------
    PORT = int(os.getenv("PORT", "5001"))
    HOST = os.getenv("HOST", "127.0.0.1")
    DEBUG = _bool("DEBUG", "false")
    TRUST_PROXY_HOPS = int(os.getenv("TRUST_PROXY_HOPS", "0"))  # set to 1 behind one reverse proxy

    # --- Secrets ----------------------------------------------------------------
    # Signs login tokens. Generate with:  python -c "import secrets; print(secrets.token_hex(32))"
    SECRET_KEY = os.getenv("SECRET_KEY", "")
    LLM_PROVIDER = os.getenv("LLM_PROVIDER", "gemini")  # "gemini" or "ollama" (local, free)
    GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
    GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite")
    OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
    OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:3b")

    # --- Authentication -----------------------------------------------------------
    TOKEN_TTL_SECONDS = int(os.getenv("TOKEN_TTL_SECONDS", "3600"))  # 1 hour
    USERS_FILE = os.getenv("USERS_FILE", os.path.join(DATA_DIR, "users.json"))

    # --- CORS -------------------------------------------------------------------------
    ALLOWED_ORIGINS = _list("ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")

    # --- Input limits -------------------------------------------------------------------
    MAX_CONTENT_LENGTH = int(os.getenv("MAX_UPLOAD_MB", "5")) * 1024 * 1024  # Flask answers 413 above this
    MAX_EVENTS = int(os.getenv("MAX_EVENTS", "500"))            # events per request
    MAX_FIELD_CHARS = int(os.getenv("MAX_FIELD_CHARS", "2000"))  # characters per log field sent to the LLM

    # --- Rate limits (requests per minute) -------------------------------------------------
    RATE_LIMIT_LOGIN = int(os.getenv("RATE_LIMIT_LOGIN", "5"))      # per client IP and per username
    RATE_LIMIT_LLM = int(os.getenv("RATE_LIMIT_LLM", "10"))         # per user, on /ioc /analyze /report
    RATE_LIMIT_DEFAULT = int(os.getenv("RATE_LIMIT_DEFAULT", "60"))  # per user, on /upload /parse

    # --- Storage -------------------------------------------------------------------------------
    UPLOAD_FOLDER = os.getenv("UPLOAD_FOLDER", os.path.join(DATA_DIR, "uploads"))
    AUDIT_LOG = os.getenv("AUDIT_LOG", os.path.join(DATA_DIR, "audit.log"))


config = Config()
