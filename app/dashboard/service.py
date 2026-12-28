import csv
import io
from contextlib import closing
from datetime import date, timedelta

from app.models import fetch_all, get_db_connection


def get_admin_dashboard_metrics(db_path):
    totals = fetch_all(
        """
        SELECT
            COUNT(*) AS total_tickets,
            SUM(CASE WHEN status NOT IN ('Resolved', 'Closed') THEN 1 ELSE 0 END) AS unresolved_tickets,
            SUM(CASE WHEN priority IN ('High', 'Critical') THEN 1 ELSE 0 END) AS critical_tickets,
            SUM(CASE WHEN assigned_to IS NULL AND status NOT IN ('Resolved', 'Closed') THEN 1 ELSE 0 END) AS unassigned_tickets
        FROM tickets
        """,
        (),
        db_path,
    )[0]
    security_events = fetch_all(
        "SELECT COUNT(*) AS total FROM security_logs",
        (),
        db_path,
    )[0]["total"]
    recent_tickets = fetch_all(
        """
        SELECT
            tickets.id,
            tickets.title,
            tickets.category,
            tickets.status,
            tickets.priority,
            tickets.updated_at,
            users.username
        FROM tickets
        JOIN users ON users.id = tickets.user_id
        ORDER BY tickets.updated_at DESC, tickets.id DESC
        LIMIT 5
        """,
        (),
        db_path,
    )
    recent_security = fetch_all(
        """
        SELECT timestamp, source_ip, payload, matched_pattern, event_type, request_path
        FROM security_logs
        ORDER BY timestamp DESC, id DESC
        LIMIT 5
        """,
        (),
        db_path,
    )

    return {
        "total_tickets": totals["total_tickets"] or 0,
        "unresolved_tickets": totals["unresolved_tickets"] or 0,
        "critical_tickets": totals["critical_tickets"] or 0,
        "unassigned_tickets": totals["unassigned_tickets"] or 0,
        "security_events": security_events or 0,
        "recent_tickets": recent_tickets,
        "recent_security": recent_security,
    }


def get_student_dashboard_metrics(db_path, user_id):
    totals = fetch_all(
        """
        SELECT
            COUNT(*) AS total_tickets,
            SUM(CASE WHEN status NOT IN ('Resolved', 'Closed') THEN 1 ELSE 0 END) AS active_tickets,
            SUM(CASE WHEN status IN ('Resolved', 'Closed') THEN 1 ELSE 0 END) AS resolved_tickets
        FROM tickets
        WHERE user_id = ?
        """,
        (user_id,),
        db_path,
    )[0]
    recent_tickets = fetch_all(
        """
        SELECT id, title, category, status, priority, updated_at
        FROM tickets
        WHERE user_id = ?
        ORDER BY updated_at DESC, id DESC
        LIMIT 5
        """,
        (user_id,),
        db_path,
    )

    return {
        "total_tickets": totals["total_tickets"] or 0,
        "active_tickets": totals["active_tickets"] or 0,
        "resolved_tickets": totals["resolved_tickets"] or 0,
        "recent_tickets": recent_tickets,
    }


def security_date_range(start_date=None, end_date=None):
    try:
        end = date.fromisoformat(end_date) if end_date else date.today()
        start = date.fromisoformat(start_date) if start_date else end - timedelta(days=29)
    except (ValueError, TypeError, OverflowError):
        raise ValueError("Use valid ISO dates") from None
    if end == date.max or start > end or (end - start).days > 365:
        raise ValueError("Select a date range of at most 366 days")
    return start, end


def get_security_event_counts(db_path, start_date=None, end_date=None, event_type=None):
    start_date, end_date = security_date_range(start_date, end_date)
    return fetch_all(
        """
        SELECT
            DATE(timestamp) AS event_date,
            event_type,
            COUNT(*) AS event_count
        FROM security_logs
        WHERE timestamp >= ? AND timestamp < ? AND (? IS NULL OR event_type = ?)
        GROUP BY DATE(timestamp), event_type
        ORDER BY event_date ASC, event_type ASC
        """,
        (start_date.isoformat(), (end_date + timedelta(days=1)).isoformat(), event_type, event_type),
        db_path,
    )


def count_unacknowledged_logs(db_path):
    return fetch_all("SELECT COUNT(*) AS n FROM security_logs WHERE is_acknowledged = ?",
                     (0,), db_path)[0]["n"]


def get_security_logs(
    db_path,
    search=None,
    event_type=None,
    page=1,
    per_page=20,
    sort_by="timestamp",
    sort_dir="desc",
):
    sort_columns = {
        "timestamp": "timestamp",
        "event_type": "event_type",
        "source_ip": "source_ip",
    }
    sort_directions = {"asc": "ASC", "desc": "DESC"}
    if sort_by not in sort_columns or sort_dir.lower() not in sort_directions:
        raise ValueError("Invalid security log sort option")
    order_sql = f"{sort_columns[sort_by]} {sort_directions[sort_dir.lower()]}, id DESC"
    filters = []
    parameters = []

    if search:
        filters.append(
            """
            (
                source_ip LIKE ?
                OR user_agent LIKE ?
                OR payload LIKE ?
                OR matched_pattern LIKE ?
                OR request_path LIKE ?
            )
            """
        )
        search_term = f"%{search}%"
        parameters.extend([search_term, search_term, search_term, search_term, search_term])

    if event_type:
        filters.append("event_type = ?")
        parameters.append(event_type)

    where_clause = f"WHERE {' AND '.join(filters)}" if filters else ""
    page_number = _safe_positive_int(page, 1)
    page_size = min(_safe_positive_int(per_page, 20), 100)
    offset = (page_number - 1) * page_size

    total = fetch_all(
        f"SELECT COUNT(*) AS total FROM security_logs {where_clause}",
        tuple(parameters),
        db_path,
    )[0]["total"]

    rows = fetch_all(
        f"""
        SELECT
            id,
            timestamp,
            source_ip,
            user_agent,
            payload,
            matched_pattern,
            event_type,
            request_path,
            request_method,
            is_acknowledged,
            acknowledged_by,
            acknowledged_at
        FROM security_logs
        {where_clause}
        ORDER BY {order_sql}
        LIMIT ? OFFSET ?
        """,
        tuple(parameters + [page_size, offset]),
        db_path,
    )

    return {
        "rows": rows,
        "total": total,
        "page": page_number,
        "per_page": page_size,
        "pages": max((total + page_size - 1) // page_size, 1),
    }


def get_audit_logs(db_path, search=None, page=1, per_page=25):
    filters = []
    parameters = []
    if search and search.strip():
        term = f"%{search.strip()}%"
        filters.append(
            "(audit_logs.action LIKE ? OR audit_logs.target_type LIKE ? OR "
            "audit_logs.details LIKE ? OR users.username LIKE ?)"
        )
        parameters.extend([term, term, term, term])
    where_clause = f"WHERE {' AND '.join(filters)}" if filters else ""
    page_number = _safe_positive_int(page, 1)
    page_size = min(_safe_positive_int(per_page, 25), 100)
    offset = (page_number - 1) * page_size
    total = fetch_all(
        f"SELECT COUNT(*) AS total FROM audit_logs LEFT JOIN users ON users.id = audit_logs.actor_user_id {where_clause}",
        tuple(parameters),
        db_path,
    )[0]["total"]
    rows = fetch_all(
        f"""
        SELECT audit_logs.id, audit_logs.created_at, audit_logs.action,
               audit_logs.target_type, audit_logs.target_id, audit_logs.details,
               users.username AS actor_username
        FROM audit_logs
        LEFT JOIN users ON users.id = audit_logs.actor_user_id
        {where_clause}
        ORDER BY audit_logs.created_at DESC, audit_logs.id DESC
        LIMIT ? OFFSET ?
        """,
        tuple(parameters + [page_size, offset]),
        db_path,
    )
    return {
        "rows": rows,
        "total": total,
        "page": page_number,
        "per_page": page_size,
        "pages": max((total + page_size - 1) // page_size, 1),
    }


def export_security_logs_csv(db_path, start_date=None, end_date=None):
    return "".join(iter_security_logs_csv(db_path, start_date, end_date))


def iter_security_logs_csv(db_path, start_date=None, end_date=None, batch_size=500):
    fieldnames = (
        "timestamp",
        "source_ip",
        "user_agent",
        "payload",
        "matched_pattern",
        "event_type",
        "request_path",
        "request_method",
    )
    yield _csv_row(fieldnames)

    filters = []
    parameters = []
    if start_date:
        filters.append("DATE(timestamp) >= DATE(?)")
        parameters.append(start_date)
    if end_date:
        filters.append("DATE(timestamp) <= DATE(?)")
        parameters.append(end_date)
    where_clause = f"WHERE {' AND '.join(filters)}" if filters else ""
    query = f"""
        SELECT timestamp, source_ip, user_agent, payload, matched_pattern,
               event_type, request_path, request_method
        FROM security_logs
        {where_clause}
        ORDER BY timestamp DESC, id DESC
    """
    with closing(get_db_connection(db_path)) as connection:
        cursor = connection.execute(query, tuple(parameters))
        while rows := cursor.fetchmany(max(1, min(int(batch_size), 5000))):
            for row in rows:
                yield _csv_row(
                    tuple(_spreadsheet_safe(row[field] or "") for field in fieldnames)
                )


def _csv_row(values):
    output = io.StringIO(newline="")
    csv.writer(output).writerow(values)
    return output.getvalue()


def export_tickets_csv(db_path, status=None, priority=None, category=None, search=None):
    from app.tickets.service import list_tickets

    rows = list_tickets(
        db_path,
        status=status,
        priority=priority,
        category=category,
        search=search,
        sort_by="created_at",
        sort_dir="desc",
    )
    fields = (
        "id", "title", "category", "description", "status", "priority",
        "username", "email", "assigned_to_username", "created_at", "updated_at",
    )
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({field: _spreadsheet_safe(row.get(field, "")) for field in fields})
    return output.getvalue()


def acknowledge_security_log(db_path, log_id, actor_user_id):
    from app.models import execute_write

    execute_write(
        """
        UPDATE security_logs
        SET is_acknowledged = 1,
            acknowledged_by = ?,
            acknowledged_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        (actor_user_id, log_id),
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
            "security_log.acknowledge",
            "security_log",
            log_id,
            "acknowledged=1",
        ),
        db_path,
    )


def get_security_settings(db_path):
    rows = fetch_all(
        """
        SELECT setting_key, setting_value
        FROM security_settings
        WHERE setting_key IN (?, ?, ?)
        """,
        ("login_failure_limit", "login_lock_minutes", "login_attempt_window_minutes"),
        db_path,
    )
    settings = {row["setting_key"]: row["setting_value"] for row in rows}
    settings.setdefault("login_failure_limit", "5")
    settings.setdefault("login_lock_minutes", "15")
    settings.setdefault("login_attempt_window_minutes", "15")
    return settings


def update_security_settings(
    db_path,
    failure_limit,
    lock_minutes,
    actor_user_id=None,
    window_minutes=15,
):
    from app.models import execute_write

    failure_limit = _bounded_int(failure_limit, 1, 20, "failure limit")
    lock_minutes = _bounded_int(lock_minutes, 1, 240, "lock minutes")
    window_minutes = _bounded_int(window_minutes, 1, 240, "attempt window")
    for key, value in (
        ("login_failure_limit", str(failure_limit)),
        ("login_lock_minutes", str(lock_minutes)),
        ("login_attempt_window_minutes", str(window_minutes)),
    ):
        execute_write(
            """
            INSERT INTO security_settings (
                setting_key,
                setting_value,
                updated_by,
                updated_at
            )
            VALUES (?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(setting_key) DO UPDATE SET
                setting_value = excluded.setting_value,
                updated_by = excluded.updated_by,
                updated_at = CURRENT_TIMESTAMP
            """,
            (key, value, actor_user_id),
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
            "security_settings.update",
            "security_settings",
            None,
            f"login_failure_limit={failure_limit};login_lock_minutes={lock_minutes};login_attempt_window_minutes={window_minutes}",
        ),
        db_path,
    )


def _get_all_security_logs(db_path, start_date=None, end_date=None):
    filters = []
    parameters = []
    if start_date:
        filters.append("DATE(timestamp) >= DATE(?)")
        parameters.append(start_date)
    if end_date:
        filters.append("DATE(timestamp) <= DATE(?)")
        parameters.append(end_date)
    where_clause = f"WHERE {' AND '.join(filters)}" if filters else ""
    return fetch_all(
        f"""
        SELECT
            timestamp,
            source_ip,
            user_agent,
            payload,
            matched_pattern,
            event_type,
            request_path,
            request_method
        FROM security_logs
        {where_clause}
        ORDER BY timestamp DESC, id DESC
        """,
        tuple(parameters),
        db_path,
    )


def _safe_positive_int(value, default):
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(parsed, 1)


def _bounded_int(value, minimum, maximum, label):
    try:
        parsed = int(value)
    except (TypeError, ValueError) as error:
        raise ValueError(f"Invalid {label}") from error
    if parsed < minimum or parsed > maximum:
        raise ValueError(f"Invalid {label}")
    return parsed


def _spreadsheet_safe(value):
    if value is None:
        return ""
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value
