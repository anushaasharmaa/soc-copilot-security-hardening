"""
SOC Copilot backend - application factory.

Security controls wired up here (finding IDs from evidence/baseline/BASELINE.md):
  F2/F3  refuses to start in debug mode on a non-local address; debug is off by default
  F4     CORS only for the origins in ALLOWED_ORIGINS, only the headers/methods the front end needs
  F7     MAX_CONTENT_LENGTH caps every request body (HTTP 413)
  F11    one place turns every error into a short JSON message; details go to the server log only
  F12    security headers on every response; the server version banner is hidden
"""
import ipaddress
import logging
import uuid

from flask import Flask, jsonify, request
from flask_cors import CORS
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from config import Config
from routes.analyze import analyze_bp
from routes.auth import auth_bp
from routes.ioc import ioc_bp
from routes.parser import parser_bp
from routes.report import report_bp
from routes.upload import upload_bp
from security.llm_guard import InputError
from security.rate_limit import RateLimiter
from services.llm_client import LLMFailure, LLMNotConfigured

logger = logging.getLogger("soc_copilot")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # A JSON API never needs to load scripts, styles or frames.
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    # Blocks other sites from embedding responses with no-cors requests; the front end uses CORS fetches,
    # which this header does not affect.
    "Cross-Origin-Resource-Policy": "same-origin",
}


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    if overrides:
        app.config.update(overrides)

    # Fail closed: without a strong secret, anyone could forge login tokens.
    if len(app.config.get("SECRET_KEY") or "") < 32:
        raise RuntimeError(
            "SECRET_KEY must be set to a random value of at least 32 characters. "
            "Generate one with: python -c \"import secrets; print(secrets.token_hex(32))\""
        )

    # Behind a reverse proxy (e.g. Render), trust exactly that many X-Forwarded-For hops so
    # rate limits and audit entries see the real client IP. Default 0 = trust none.
    hops = int(app.config.get("TRUST_PROXY_HOPS", 0))
    if hops:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=hops, x_proto=hops)

    app.extensions["rate_limiter"] = RateLimiter()

    CORS(
        app,
        origins=app.config["ALLOWED_ORIGINS"],
        methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
        max_age=600,
        always_send=False,  # only answer CORS headers when the browser actually sent an Origin
    )

    for bp in (auth_bp, upload_bp, parser_bp, ioc_bp, analyze_bp, report_bp):
        app.register_blueprint(bp)

    @app.route("/", methods=["GET"])
    def index():
        return jsonify({"message": "SOC Copilot Running"})

    @app.after_request
    def add_security_headers(response):
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    # --- Errors: short JSON for the client, full details only in the server log ---------------
    @app.errorhandler(InputError)
    def bad_input(err):
        return jsonify({"error": str(err)}), 400  # InputError messages are written by us, safe to show

    @app.errorhandler(LLMNotConfigured)
    def llm_not_configured(_err):
        return jsonify({"error": "The AI analysis service is not configured on this server."}), 503

    @app.errorhandler(LLMFailure)
    def llm_failed(_err):
        return jsonify({"error": "The AI analysis service failed. Please try again later."}), 502

    @app.errorhandler(HTTPException)
    def http_error(err):
        messages = {413: f"File or request too large (limit {app.config['MAX_CONTENT_LENGTH'] // (1024 * 1024)} MB)."}
        return jsonify({"error": messages.get(err.code, err.name)}), err.code

    @app.errorhandler(Exception)
    def unexpected_error(err):
        incident = uuid.uuid4().hex[:12]
        logger.exception("Unhandled error (reference %s)", incident)
        return jsonify({"error": "Internal server error", "reference": incident}), 500

    return app


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


if __name__ == "__main__":
    from werkzeug.serving import WSGIRequestHandler

    logging.basicConfig(level=logging.INFO)
    if Config.DEBUG and not _is_loopback(Config.HOST):
        raise SystemExit("Refusing to run the debugger on a non-local address. Set DEBUG=false or HOST=127.0.0.1.")

    # Hide "Werkzeug/x.y Python/x.y" from the Server header (finding F12).
    WSGIRequestHandler.server_version = "SOC-Copilot"
    WSGIRequestHandler.sys_version = ""

    create_app().run(host=Config.HOST, port=Config.PORT, debug=Config.DEBUG)
