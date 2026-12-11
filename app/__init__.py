"""Phishing Light application factory."""

from __future__ import annotations

import os

from flask import Flask, abort, jsonify, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect

csrf = CSRFProtect()
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["60 per minute", "1000 per hour"],
    storage_uri="memory://",
)


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)

    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY", "dev-only-change-me"),
        MAX_CONTENT_LENGTH=1024 * 1024,
        MAX_URL_LENGTH=2048,
        REPORT_STORE=os.path.join(app.instance_path, "reports.jsonl"),
        RATELIMIT_ENABLED=os.environ.get("RATELIMIT_ENABLED", "1").lower()
        not in {"0", "false", "no"},
        RATELIMIT_STORAGE_URI="memory://",
    )
    if test_config:
        app.config.update(test_config)

    os.makedirs(app.instance_path, exist_ok=True)

    csrf.init_app(app)
    limiter.init_app(app)

    from .routes import api_bp, main_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(api_bp, url_prefix="/api")
    csrf.exempt(api_bp)

    @app.before_request
    def limit_non_bulk_request_size():
        # Bulk uploads may use up to MAX_CONTENT_LENGTH; everything else is
        # capped tightly to keep the scanner and API lightweight.
        if request.endpoint in {"main.bulk_check", "static"}:
            return None
        if request.content_length is not None and request.content_length > 16 * 1024:
            abort(413)
        return None

    def _wants_json() -> bool:
        return request.path.startswith("/api/")

    @app.errorhandler(413)
    def handle_413(error):
        message = "That request is too large. URLs must be under 2,048 characters."
        if _wants_json():
            return jsonify(ok=False, error=message), 413
        return render_template("error.html", code=413, title="Request too large", message=message), 413

    @app.errorhandler(404)
    def handle_404(error):
        if _wants_json():
            return jsonify(ok=False, error="Not found."), 404
        return (
            render_template(
                "error.html",
                code=404,
                title="Page not found",
                message="The page you are looking for does not exist.",
            ),
            404,
        )

    @app.errorhandler(429)
    def handle_429(error):
        message = "Too many requests. Please wait a moment and try again."
        if _wants_json():
            return jsonify(ok=False, error=message), 429
        return render_template("error.html", code=429, title="Slow down", message=message), 429

    @app.errorhandler(CSRFError)
    def handle_csrf(error):
        message = "Your session expired or the form was tampered with. Reload the page and try again."
        if _wants_json():
            return jsonify(ok=False, error=message), 400
        return render_template("error.html", code=400, title="Form expired", message=message), 400

    @app.errorhandler(500)
    def handle_500(error):
        if _wants_json():
            return jsonify(ok=False, error="Something went wrong on our side. Please try again."), 500
        return (
            render_template(
                "error.html",
                code=500,
                title="Something went wrong",
                message="An unexpected error occurred. Please try again.",
            ),
            500,
        )

    return app


# WSGI compatibility with the earlier single-file deployment (`gunicorn app:app`).
# The app factory stays the primary entry point used by `run.py`.
app = create_app()
