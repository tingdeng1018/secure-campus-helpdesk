import secrets


CSRF_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def register_csrf_protection(app):
    from flask import abort, request, session

    @app.before_request
    def csrf_protect():
        if request.method not in CSRF_METHODS:
            return None

        session_token = session.get("csrf_token")
        request_token = request.form.get("csrf_token") or request.headers.get(
            "X-CSRFToken"
        )
        if (
            not session_token
            or not request_token
            or not secrets.compare_digest(session_token, request_token)
        ):
            abort(400, description="Invalid request")

        return None

    @app.context_processor
    def inject_csrf_token():
        return {"csrf_token": generate_csrf_token}


def generate_csrf_token():
    from flask import session

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]
