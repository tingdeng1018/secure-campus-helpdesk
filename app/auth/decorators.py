from functools import wraps

from flask import abort, current_app, redirect, request, session, url_for

from app.models import fetch_all


def current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None

    rows = fetch_all(
        """
        SELECT id, username, email, role, full_name, is_active
        FROM users
        WHERE id = ?
        """,
        (user_id,),
        current_app.config["DATABASE_PATH"],
    )
    if not rows or not rows[0]["is_active"]:
        session.clear()
        return None

    user = rows[0]
    session["username"] = user["username"]
    session["role"] = user["role"]
    return user


def login_required(view_func):
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            if request.path.startswith("/dashboard/api/"):
                return {"error": "Forbidden"}, 403
            return redirect(url_for("auth.login"))
        return view_func(*args, **kwargs)

    return wrapper


def admin_required(view_func):
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            if request.path.startswith("/dashboard/api/"):
                return {"error": "Forbidden"}, 403
            return redirect(url_for("auth.login"))
        if user["role"] != "admin":
            abort(403)
        return view_func(*args, **kwargs)

    return wrapper
