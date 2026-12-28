from pathlib import Path
from uuid import uuid4

from flask import (
    Blueprint,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.utils import secure_filename

from app.auth.decorators import current_user, login_required
from app.tickets.uploads import resave_clean_image, validate_image_upload
from app.tickets.service import (
    ALLOWED_CATEGORIES,
    ALLOWED_PRIORITIES,
    ALLOWED_SORT_FIELDS,
    ALLOWED_STATUSES,
    STATUS_TRANSITIONS,
    create_ticket,
    get_ticket_by_image_path,
    get_ticket,
    list_tickets,
    list_ticket_categories,
    list_active_admins,
    add_ticket_comment,
    get_ticket_comments,
    get_ticket_comments_since,
    close_ticket_by_student,
    update_ticket_admin,
    get_ticket_status_history,
    validate_ticket_fields,
)


tickets_bp = Blueprint("tickets", __name__, url_prefix="/tickets")


@tickets_bp.route("/", methods=["GET"])
@login_required
def index():
    user = _current_user()

    if user["role"] == "admin":
        try:
            tickets = list_tickets(
                db_path=current_app.config["DATABASE_PATH"],
                status=request.args.get("status") or None,
                priority=request.args.get("priority") or None,
                category=request.args.get("category") or None,
                search=request.args.get("search") or None,
                assigned_to=request.args.get("assigned_to") or None,
                sort_by=request.args.get("sort_by", "created_at"),
                sort_dir=request.args.get("sort_dir", "desc"),
            )
        except ValueError:
            flash("Invalid filter or sort option.", "danger")
            tickets = list_tickets(
                db_path=current_app.config["DATABASE_PATH"],
                sort_by="created_at",
                sort_dir="desc",
            )
        return render_template(
            "tickets/admin_list.html",
            tickets=tickets,
            statuses=ALLOWED_STATUSES,
            priorities=ALLOWED_PRIORITIES,
            sort_fields=ALLOWED_SORT_FIELDS.keys(),
            categories=list_ticket_categories(current_app.config["DATABASE_PATH"]),
            assignees=list_active_admins(current_app.config["DATABASE_PATH"]),
            filters=request.args,
        )

    status = request.args.get("status") or None
    category = request.args.get("category") or None
    search = request.args.get("search", "").strip()
    try:
        tickets = list_tickets(
            db_path=current_app.config["DATABASE_PATH"],
            user_id=user["id"],
            status=status,
            category=category,
            search=search,
            sort_by=request.args.get("sort_by", "created_at"),
            sort_dir=request.args.get("sort_dir", "desc"),
        )
    except ValueError:
        flash("Invalid ticket filter.", "danger")
        return redirect(url_for("tickets.index"))
    if request.args.get("live") == "1":
        return render_template("tickets/student_list.html", tickets=tickets,
                               filters=request.args, live=True), {"Cache-Control": "no-store"}
    return render_template(
        "tickets/student_list.html",
        tickets=tickets,
        statuses=ALLOWED_STATUSES,
        categories=list_ticket_categories(current_app.config["DATABASE_PATH"], user["id"]),
        filters=request.args,
    )


@tickets_bp.route("/new", methods=["GET", "POST"])
@login_required
def new_ticket():
    user = _current_user()

    if request.method == "POST":
        try:
            title, category, description = validate_ticket_fields(
                request.form.get("title", ""),
                request.form.get("category", ""),
                request.form.get("description", ""),
            )
            image_path = _save_optional_image(request.files.get("image"))
        except ValueError as error:
            flash(str(error), "danger")
            return render_template("tickets/new.html"), 400

        try:
            create_ticket(
                db_path=current_app.config["DATABASE_PATH"],
                user_id=user["id"],
                title=title,
                category=category,
                description=description,
                image_path=image_path,
            )
        except ValueError as error:
            flash(str(error), "danger")
            return render_template("tickets/new.html"), 400

        flash("Ticket submitted successfully.", "success")
        return redirect(url_for("tickets.index"))

    return render_template("tickets/new.html")


@tickets_bp.route("/<int:ticket_id>", methods=["GET", "POST"])
@login_required
def detail(ticket_id):
    user = _current_user()

    ticket = get_ticket(current_app.config["DATABASE_PATH"], ticket_id)
    if not ticket:
        return ("Ticket not found", 404)

    if user["role"] != "admin" and ticket["user_id"] != user["id"]:
        return ("Forbidden", 403)

    if request.method == "POST":
        action = request.form.get("action", "update")
        if action == "reply":
            try:
                add_ticket_comment(
                    current_app.config["DATABASE_PATH"],
                    ticket_id,
                    user["id"],
                    request.form.get("body", ""),
                )
            except ValueError as error:
                flash(str(error), "danger")
            else:
                flash("Reply added.", "success")
        elif action == "close" and user["role"] == "student":
            try:
                close_ticket_by_student(
                    current_app.config["DATABASE_PATH"], ticket_id, user["id"]
                )
            except ValueError as error:
                flash(str(error), "danger")
            else:
                flash("Ticket closed successfully.", "success")
        elif action == "update" and user["role"] == "admin":
            try:
                update_ticket_admin(
                    db_path=current_app.config["DATABASE_PATH"],
                    ticket_id=ticket_id,
                    status=request.form.get("status", ""),
                    priority=request.form.get("priority", ""),
                    internal_notes=request.form.get("internal_notes", ""),
                    actor_user_id=user["id"],
                    category=request.form.get("category"),
                    assigned_to=request.form.get("assigned_to", ""),
                )
            except ValueError:
                flash("Invalid ticket update.", "danger")
            else:
                flash("Ticket updated successfully.", "success")
        else:
            return ("Forbidden", 403)

        return redirect(url_for("tickets.detail", ticket_id=ticket_id))

    return render_template(
        "tickets/detail.html",
        ticket=ticket,
        statuses=(ticket["status"], *STATUS_TRANSITIONS[ticket["status"]]),
        priorities=ALLOWED_PRIORITIES,
        categories=ALLOWED_CATEGORIES,
        is_admin=user["role"] == "admin",
        status_history=get_ticket_status_history(
            current_app.config["DATABASE_PATH"],
            ticket_id,
        ),
        comments=get_ticket_comments(current_app.config["DATABASE_PATH"], ticket_id),
        assignees=list_active_admins(current_app.config["DATABASE_PATH"]),
    )


@tickets_bp.route("/attachments/<path:filename>", methods=["GET"])
@login_required
def download_attachment(filename):
    safe_name = secure_filename(filename)
    if safe_name != filename:
        return ("Ticket not found", 404)

    image_path = url_for("tickets.download_attachment", filename=safe_name)
    ticket = get_ticket_by_image_path(current_app.config["DATABASE_PATH"], image_path)
    if not ticket:
        return ("Ticket not found", 404)

    user = _current_user()
    if user["role"] != "admin" and ticket["user_id"] != user["id"]:
        return ("Forbidden", 403)

    return send_from_directory(
        current_app.config["UPLOAD_FOLDER"],
        safe_name,
        as_attachment=False,
    )


@tickets_bp.route("/<int:ticket_id>/messages", methods=["GET"])
@login_required
def ticket_messages(ticket_id):
    ticket = get_ticket(current_app.config["DATABASE_PATH"], ticket_id)
    if not ticket:
        return jsonify({"error": "Ticket not found"}), 404

    user = _current_user()
    if user["role"] != "admin" and ticket["user_id"] != user["id"]:
        return jsonify({"error": "Forbidden"}), 403

    try:
        after_id = max(int(request.args.get("after_id", "0")), 0)
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid message cursor"}), 400

    comments = get_ticket_comments_since(
        current_app.config["DATABASE_PATH"], ticket_id, after_id
    )
    result = {"comments": comments}
    if user["role"] != "admin":
        result["ticket_state"] = {key: ticket[key] for key in ("status", "priority", "category")}
        result["ticket_state"]["history"] = [
            {key: entry[key] for key in
             ("id", "old_status", "new_status", "created_at", "changed_by_username")}
            for entry in get_ticket_status_history(current_app.config["DATABASE_PATH"], ticket_id)
        ]
    response = jsonify(result)
    response.headers["Cache-Control"] = "no-store"
    return response


def _current_user():
    return current_user()


def _save_optional_image(file_storage):
    if not file_storage or not file_storage.filename:
        return None

    filename = secure_filename(file_storage.filename)
    validation = validate_image_upload(
        stream=file_storage.stream,
        filename=filename,
        content_type=file_storage.content_type,
        max_bytes=current_app.config["MAX_CONTENT_LENGTH"],
    )
    if not validation["valid"]:
        raise ValueError(validation["error"])

    upload_dir = Path(current_app.config["UPLOAD_FOLDER"])
    upload_dir.mkdir(parents=True, exist_ok=True)
    stored_name = f"{uuid4().hex}.{validation['extension']}"
    resave_clean_image(
        file_storage.stream,
        upload_dir / stored_name,
        validation["format"],
    )
    return url_for("tickets.download_attachment", filename=stored_name)
