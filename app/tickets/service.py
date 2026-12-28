from contextlib import closing

from app.models import execute_write, fetch_all, get_db_connection


ALLOWED_STATUSES = ("Submitted", "In-Progress", "Resolved", "Closed")
STATUS_TRANSITIONS = {
    "Submitted": ("In-Progress",),
    "In-Progress": ("Resolved",),
    "Resolved": ("Closed",),
    "Closed": (),
}
ALLOWED_PRIORITIES = ("Low", "Medium", "High", "Critical")
ALLOWED_CATEGORIES = ("Electrical", "Plumbing", "HVAC", "IT", "Other")
ALLOWED_SORT_FIELDS = {
    "created_at": "tickets.created_at",
    "updated_at": "tickets.updated_at",
    "status": "tickets.status",
    "priority": "tickets.priority",
    "category": "tickets.category",
    "title": "tickets.title",
    "assigned_to": "tickets.assigned_to",
}
ALLOWED_SORT_DIRECTIONS = {"asc": "ASC", "desc": "DESC"}
_KEEP_ASSIGNMENT = object()


def create_ticket(db_path, user_id, title, category, description, image_path=None):
    title, category, description = validate_ticket_fields(title, category, description)

    with closing(get_db_connection(db_path)) as connection:
        cursor = connection.execute(
            """
            INSERT INTO tickets (
                user_id,
                title,
                category,
                description,
                image_path
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, title, category, description, image_path),
        )
        ticket_id = cursor.lastrowid
        connection.execute(
            """
            INSERT INTO ticket_status_history (
                ticket_id, old_status, new_status, changed_by
            ) VALUES (?, NULL, ?, ?)
            """,
            (ticket_id, "Submitted", user_id),
        )
        connection.commit()
        return ticket_id


def validate_ticket_fields(title, category, description):
    title = title.strip()
    category = category.strip()
    description = description.strip()
    if not title or not category or not description:
        raise ValueError("Title, category, and description are required")
    if len(title) > 200 or len(category) > 50 or len(description) > 2000:
        raise ValueError("Ticket title, category, or description exceeds the allowed length")
    _validate_choice("category", category, ALLOWED_CATEGORIES)
    return title, category, description


def get_ticket(db_path, ticket_id):
    rows = fetch_all(
        """
        SELECT
            tickets.*,
            users.username,
            users.email
        FROM tickets
        JOIN users ON users.id = tickets.user_id
        WHERE tickets.id = ?
        """,
        (ticket_id,),
        db_path,
    )
    return rows[0] if rows else None


def get_ticket_by_image_path(db_path, image_path):
    rows = fetch_all(
        """
        SELECT
            tickets.*,
            users.username,
            users.email
        FROM tickets
        JOIN users ON users.id = tickets.user_id
        WHERE tickets.image_path = ?
        """,
        (image_path,),
        db_path,
    )
    return rows[0] if rows else None


def list_tickets(
    db_path,
    status=None,
    priority=None,
    category=None,
    user_id=None,
    sort_by="created_at",
    sort_dir="desc",
    search=None,
    assigned_to=None,
):
    order_column = _safe_sort_column(sort_by)
    order_direction = _safe_sort_direction(sort_dir)
    filters = []
    parameters = []

    if status:
        _validate_choice("status", status, ALLOWED_STATUSES)
        filters.append("tickets.status = ?")
        parameters.append(status)
    if priority:
        _validate_choice("priority", priority, ALLOWED_PRIORITIES)
        filters.append("tickets.priority = ?")
        parameters.append(priority)
    if category:
        filters.append("tickets.category = ?")
        parameters.append(category)
    if user_id is not None:
        filters.append("tickets.user_id = ?")
        parameters.append(user_id)
    if assigned_to == "unassigned":
        filters.append("tickets.assigned_to IS NULL")
    elif assigned_to not in (None, ""):
        try:
            assignee_id = int(assigned_to)
        except (TypeError, ValueError) as error:
            raise ValueError("Invalid assignee") from error
        filters.append("tickets.assigned_to = ?")
        parameters.append(assignee_id)
    if search and search.strip():
        term = f"%{search.strip()}%"
        filters.append(
            "(tickets.title LIKE ? OR tickets.category LIKE ? OR "
            "tickets.description LIKE ? OR users.username LIKE ? OR "
            "CAST(tickets.id AS TEXT) LIKE ?)"
        )
        parameters.extend([term, term, term, term, term])

    where_clause = f"WHERE {' AND '.join(filters)}" if filters else ""

    return fetch_all(
        f"""
        SELECT
            tickets.id,
            tickets.user_id,
            tickets.title,
            tickets.category,
            tickets.description,
            tickets.image_path,
            tickets.status,
            tickets.priority,
            tickets.internal_notes,
            tickets.assigned_to,
            tickets.created_at,
            tickets.updated_at,
            users.username,
            users.email,
            assignee.username AS assigned_to_username
        FROM tickets
        JOIN users ON users.id = tickets.user_id
        LEFT JOIN users AS assignee ON assignee.id = tickets.assigned_to
        {where_clause}
        ORDER BY {order_column} {order_direction}, tickets.id DESC
        """,
        tuple(parameters),
        db_path,
    )


def list_ticket_categories(db_path, user_id=None):
    query = "SELECT DISTINCT category FROM tickets"
    parameters = ()
    if user_id is None:
        rows = fetch_all(query, parameters, db_path)
    else:
        rows = fetch_all(
            f"{query} WHERE user_id = ?",
            (user_id,),
            db_path,
        )
    return sorted(
        set(ALLOWED_CATEGORIES).union(row["category"] for row in rows),
        key=str.casefold,
    )


def list_active_admins(db_path):
    return fetch_all(
        "SELECT id, username, full_name FROM users WHERE role = ? AND is_active = 1 ORDER BY username COLLATE NOCASE",
        ("admin",),
        db_path,
    )


def add_ticket_comment(db_path, ticket_id, user_id, body):
    cleaned = body.strip()
    if not cleaned or len(cleaned) > 5000:
        raise ValueError("Reply must contain 1 to 5000 characters")
    comment_id = execute_write(
        "INSERT INTO ticket_comments (ticket_id, user_id, body) VALUES (?, ?, ?)",
        (ticket_id, user_id, cleaned),
        db_path,
    )
    execute_write(
        "UPDATE tickets SET updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        (ticket_id,),
        db_path,
    )
    return comment_id


def get_ticket_comments(db_path, ticket_id):
    return fetch_all(
        """
        SELECT ticket_comments.id, ticket_comments.body, ticket_comments.created_at,
               users.username, users.role
        FROM ticket_comments
        LEFT JOIN users ON users.id = ticket_comments.user_id
        WHERE ticket_comments.ticket_id = ?
        ORDER BY ticket_comments.created_at ASC, ticket_comments.id ASC
        """,
        (ticket_id,),
        db_path,
    )


def get_ticket_comments_since(db_path, ticket_id, after_id=0):
    return fetch_all(
        """
        SELECT ticket_comments.id, ticket_comments.body, ticket_comments.created_at,
               users.username, users.role
        FROM ticket_comments
        LEFT JOIN users ON users.id = ticket_comments.user_id
        WHERE ticket_comments.ticket_id = ? AND ticket_comments.id > ?
        ORDER BY ticket_comments.id ASC
        LIMIT 100
        """,
        (ticket_id, after_id),
        db_path,
    )


def update_ticket_admin(
    db_path,
    ticket_id,
    status,
    priority,
    internal_notes="",
    actor_user_id=None,
    category=None,
    assigned_to=_KEEP_ASSIGNMENT,
):
    _validate_choice("status", status, ALLOWED_STATUSES)
    _validate_choice("priority", priority, ALLOWED_PRIORITIES)

    existing = fetch_all(
        "SELECT status, category, assigned_to FROM tickets WHERE id = ?",
        (ticket_id,),
        db_path,
    )
    if not existing:
        raise ValueError("Ticket not found")

    if len(internal_notes or "") > 1000:
        raise ValueError("Internal notes must be 1000 characters or fewer")

    old_status = existing[0]["status"]
    _validate_transition(old_status, status)
    if category is not None:
        category = category.strip()
        if not category or len(category) > 50:
            raise ValueError("Invalid category")
        if category != existing[0]["category"] and category not in ALLOWED_CATEGORIES:
            raise ValueError("Invalid category")
    if assigned_to is _KEEP_ASSIGNMENT:
        assigned_to = existing[0]["assigned_to"]
    elif assigned_to in ("", None):
        assigned_to = None
    else:
        try:
            assigned_to = int(assigned_to)
        except (TypeError, ValueError) as error:
            raise ValueError("Invalid assignee") from error
        active_admin = fetch_all(
            "SELECT id FROM users WHERE id = ? AND role = ? AND is_active = 1",
            (assigned_to, "admin"),
            db_path,
        )
        if not active_admin:
            raise ValueError("Invalid assignee")
    execute_write(
        """
        UPDATE tickets
        SET status = ?,
            priority = ?,
            internal_notes = ?,
            category = COALESCE(?, category),
            assigned_to = ?,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        (status, priority, internal_notes, category, assigned_to, ticket_id),
        db_path,
    )
    if old_status != status:
        execute_write(
            """
            INSERT INTO ticket_status_history (
                ticket_id,
                old_status,
                new_status,
                changed_by
            )
            VALUES (?, ?, ?, ?)
            """,
            (ticket_id, old_status, status, actor_user_id),
            db_path,
        )
    execute_write(
        """
        INSERT INTO audit_logs (
            actor_user_id,
            action,
            target_type,
            target_id,
            details
        )
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            actor_user_id,
            "ticket.update",
            "ticket",
            ticket_id,
            f"status={status};priority={priority};category={category or existing[0]['category']};assigned_to={assigned_to}",
        ),
        db_path,
    )


def close_ticket_by_student(db_path, ticket_id, user_id):
    rows = fetch_all(
        "SELECT status FROM tickets WHERE id = ? AND user_id = ?",
        (ticket_id, user_id),
        db_path,
    )
    if not rows or rows[0]["status"] != "Resolved":
        raise ValueError("Only your resolved tickets can be closed")

    execute_write(
        "UPDATE tickets SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND user_id = ?",
        ("Closed", ticket_id, user_id),
        db_path,
    )
    execute_write(
        "INSERT INTO ticket_status_history (ticket_id, old_status, new_status, changed_by) VALUES (?, ?, ?, ?)",
        (ticket_id, "Resolved", "Closed", user_id),
        db_path,
    )
    execute_write(
        "INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, details) VALUES (?, ?, ?, ?, ?)",
        (user_id, "ticket.close", "ticket", ticket_id, "closed_by_requester=1"),
        db_path,
    )


def get_ticket_status_history(db_path, ticket_id):
    return fetch_all(
        """
        SELECT
            ticket_status_history.*,
            users.username AS changed_by_username
        FROM ticket_status_history
        LEFT JOIN users ON users.id = ticket_status_history.changed_by
        WHERE ticket_status_history.ticket_id = ?
        ORDER BY ticket_status_history.created_at ASC, ticket_status_history.id ASC
        """,
        (ticket_id,),
        db_path,
    )


def _validate_choice(field_name, value, allowed_values):
    if value not in allowed_values:
        raise ValueError(f"Invalid {field_name}")


def _validate_transition(old_status, new_status):
    if new_status != old_status and new_status not in STATUS_TRANSITIONS.get(old_status, ()):
        raise ValueError("Invalid status transition")


def _safe_sort_column(sort_by):
    if sort_by not in ALLOWED_SORT_FIELDS:
        raise ValueError("Invalid sort field")
    return ALLOWED_SORT_FIELDS[sort_by]


def _safe_sort_direction(sort_dir):
    normalized = sort_dir.lower()
    if normalized not in ALLOWED_SORT_DIRECTIONS:
        raise ValueError("Invalid sort direction")
    return ALLOWED_SORT_DIRECTIONS[normalized]
