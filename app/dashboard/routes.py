from flask import Blueprint, Response, current_app, jsonify, redirect, render_template, request, session, stream_with_context, url_for

from app.auth.decorators import admin_required, current_user, login_required
from app.dashboard.service import (
    acknowledge_security_log,
    count_unacknowledged_logs,
    export_tickets_csv,
    get_admin_dashboard_metrics,
    get_audit_logs,
    get_security_event_counts,
    get_security_logs,
    get_security_settings,
    get_student_dashboard_metrics,
    iter_security_logs_csv,
    security_date_range,
    update_security_settings,
)


dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/dashboard")


@dashboard_bp.route("/", methods=["GET"])
@login_required
def index():
    user = current_user()
    if user["role"] == "admin":
        metrics = get_admin_dashboard_metrics(current_app.config["DATABASE_PATH"])
        return render_template("dashboard/admin_overview.html", metrics=metrics)

    metrics = get_student_dashboard_metrics(
        current_app.config["DATABASE_PATH"],
        user["id"],
    )
    if request.args.get("live") == "1":
        return render_template("dashboard/student_overview.html", metrics=metrics,
                               live=True), {"Cache-Control": "no-store"}
    return render_template("dashboard/student_overview.html", metrics=metrics)


@dashboard_bp.route("/security", methods=["GET"])
@admin_required
def security():
    from flask import abort
    try:
        chart_start, chart_end = security_date_range(
            request.args.get("from"), request.args.get("to")
        )
    except ValueError:
        abort(400)
    try:
        logs = get_security_logs(
            current_app.config["DATABASE_PATH"],
            search=request.args.get("search") or None,
            event_type=request.args.get("event_type") or None,
            page=request.args.get("page", 1),
            per_page=10,
            sort_by=request.args.get("sort_by", "timestamp"),
            sort_dir=request.args.get("sort_dir", "desc"),
        )
    except ValueError:
        logs = get_security_logs(
            current_app.config["DATABASE_PATH"],
            search=request.args.get("search") or None,
            event_type=request.args.get("event_type") or None,
            page=request.args.get("page", 1),
            per_page=10,
        )
    return render_template(
        "dashboard/security.html",
        logs=logs,
        unacknowledged=count_unacknowledged_logs(current_app.config["DATABASE_PATH"]),
        filters=request.args,
        event_types=("SQLI", "XSS", "SUSPICIOUS_INPUT", "BRUTE_FORCE"),
        settings=get_security_settings(current_app.config["DATABASE_PATH"]),
        chart_start=chart_start.isoformat(),
        chart_end=chart_end.isoformat(),
    )


@dashboard_bp.route("/audit-logs", methods=["GET"])
@admin_required
def audit_logs():
    logs = get_audit_logs(
        current_app.config["DATABASE_PATH"],
        search=request.args.get("search") or None,
        page=request.args.get("page", 1),
    )
    return render_template(
        "dashboard/audit_logs.html",
        logs=logs,
        filters=request.args,
    )


@dashboard_bp.route("/api/security-events", methods=["GET"])
@admin_required
def security_events_api():
    from flask import make_response
    try:
        rows = get_security_event_counts(
            current_app.config["DATABASE_PATH"],
            request.args.get("from"), request.args.get("to"),
            event_type=request.args.get("event_type") or None,
        )
    except ValueError:
        return {"error": "Invalid date range"}, 400
    response = make_response(
        jsonify(rows)
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@dashboard_bp.route("/security-logs.csv", methods=["GET"])
@admin_required
def export_security_logs():
    csv_rows = iter_security_logs_csv(
        current_app.config["DATABASE_PATH"],
        start_date=request.args.get("from") or None,
        end_date=request.args.get("to") or None,
    )
    return Response(
        stream_with_context(csv_rows),
        mimetype="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=security_logs.csv"
        },
    )


@dashboard_bp.route("/tickets.csv", methods=["GET"])
@admin_required
def export_tickets():
    try:
        csv_text = export_tickets_csv(
            current_app.config["DATABASE_PATH"],
            status=request.args.get("status") or None,
            priority=request.args.get("priority") or None,
            category=request.args.get("category") or None,
            search=request.args.get("search") or None,
        )
    except ValueError:
        from flask import flash

        flash("Invalid ticket export filter.", "danger")
        return redirect(url_for("tickets.index"))
    return Response(
        csv_text,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=tickets.csv"},
    )


@dashboard_bp.route("/security/logs/<int:log_id>/acknowledge", methods=["POST"])
@admin_required
def acknowledge_log(log_id):
    user = current_user()
    acknowledge_security_log(current_app.config["DATABASE_PATH"], log_id, user["id"])
    return redirect(url_for("dashboard.security"))


@dashboard_bp.route("/security/settings", methods=["POST"])
@admin_required
def update_security_settings_view():
    user = current_user()
    try:
        update_security_settings(
            current_app.config["DATABASE_PATH"],
            failure_limit=request.form.get("login_failure_limit"),
            lock_minutes=request.form.get("login_lock_minutes"),
            actor_user_id=user["id"],
            window_minutes=request.form.get("login_attempt_window_minutes"),
        )
    except ValueError:
        from flask import flash

        flash("Invalid security settings.", "danger")
    else:
        from flask import flash

        flash("Security settings updated successfully.", "success")
    return redirect(url_for("dashboard.security"))
