import os
from pathlib import Path

from app.config import Config, ProductionConfig, get_config_class
from app.models import init_db
from app.security.csrf import register_csrf_protection
from app.security.middleware import register_security_middleware


def create_app(config_class=None):
    from flask import Flask, redirect, url_for
    from app.auth.routes import auth_bp
    from app.dashboard.routes import dashboard_bp
    from app.tickets.routes import tickets_bp

    config_class = config_class or get_config_class()
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_class)
    if not app.testing:
        canonical_db = Path(__file__).resolve().parent.parent / 'instance' / 'secure_campus_helpdesk.sqlite3'
        if Path(app.config['DATABASE_PATH']).resolve() != canonical_db.resolve():
            raise RuntimeError('Non-test instances must use the canonical project database')
        # Old project cookies may contain IDs belonging to different people.
        app.config['SESSION_COOKIE_NAME'] = 'campus_helpdesk_session_v2'

    if os.environ.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
    if not app.config.get("SECRET_KEY"):
        raise RuntimeError("SECRET_KEY is required")
    if issubclass(config_class, ProductionConfig) and not os.environ.get("SECRET_KEY"):
        raise RuntimeError("Production SECRET_KEY must be set from the environment")

    if app.config.get("TRUST_PROXY_HEADERS"):
        from werkzeug.middleware.proxy_fix import ProxyFix

        proxy_hops = int(app.config.get("TRUSTED_PROXY_HOPS", 1))
        if not 1 <= proxy_hops <= 5:
            raise RuntimeError("TRUSTED_PROXY_HOPS must be between 1 and 5")
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxy_hops, x_proto=proxy_hops)

    app.config["SESSION_COOKIE_HTTPONLY"] = bool(
        app.config.get("SESSION_COOKIE_HTTPONLY", True)
    )
    app.config["SESSION_COOKIE_SAMESITE"] = app.config.get(
        "SESSION_COOKIE_SAMESITE", "Lax"
    )
    app.config["SESSION_COOKIE_SECURE"] = bool(
        app.config.get("SESSION_COOKIE_SECURE", False)
    )

    init_db(app.config["DATABASE_PATH"])
    if app.config.get("SECURITY_LOG_ASYNC", not app.config.get("TESTING")):
        from app.security.log_queue import get_security_log_writer

        app.extensions["security_log_writer"] = get_security_log_writer(
            app.config["DATABASE_PATH"]
        )

    # Security inspection must run before CSRF so malicious payloads are logged
    # even when the submitted form token is missing or invalid.
    register_security_middleware(app)
    register_csrf_protection(app)
    _register_security_headers(app)
    _register_error_handlers(app)

    app.register_blueprint(auth_bp)
    app.register_blueprint(tickets_bp)
    app.register_blueprint(dashboard_bp)

    @app.route("/")
    def home():
        from flask import session

        if session.get("user_id"):
            return redirect(url_for("dashboard.index"))
        return redirect(url_for("auth.login"))

    return app


def _register_security_headers(app):
    """Attach baseline HTTP security headers to every response."""

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = _content_security_policy(app)
        return response


def _content_security_policy(app):
    if app.config.get("ENV_NAME") == "production":
        return (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'"
        )
    return (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'"
    )


def _register_error_handlers(app):
    from flask import render_template

    def render_error(status_code, title, message):
        return (
            render_template(
                "errors/error.html",
                status_code=status_code,
                title=title,
                message=message,
            ),
            status_code,
        )

    @app.errorhandler(400)
    def bad_request(_error):
        return render_error(400, "Bad Request", "The request could not be processed.")

    @app.errorhandler(403)
    def forbidden(_error):
        return render_error(403, "Forbidden", "You do not have permission to access this resource.")

    @app.errorhandler(404)
    def not_found(_error):
        return render_error(404, "Not Found", "The requested resource was not found.")

    @app.errorhandler(413)
    def payload_too_large(_error):
        return render_error(413, "File Too Large", "The uploaded file exceeds the allowed size.")

    @app.errorhandler(500)
    def internal_error(_error):
        return render_error(500, "Server Error", "An unexpected error occurred.")
