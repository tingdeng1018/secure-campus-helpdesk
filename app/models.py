import sqlite3
from contextlib import closing
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DATABASE_PATH = BASE_DIR / "instance" / "secure_campus_helpdesk.sqlite3"


def get_db_connection(db_path=DEFAULT_DATABASE_PATH):
    database_path = Path(db_path)
    database_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 10000")
    connection.execute("PRAGMA synchronous = NORMAL")
    return connection


def init_db(db_path=DEFAULT_DATABASE_PATH):
    with closing(get_db_connection(db_path)) as connection:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA synchronous = NORMAL")
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'student'
                    CHECK (role IN ('student', 'admin')),
                full_name TEXT,
                email_verified INTEGER NOT NULL DEFAULT 1
                    CHECK (email_verified IN (0, 1)),
                is_active INTEGER NOT NULL DEFAULT 1
                    CHECK (is_active IN (0, 1)),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_login TEXT
            );

            CREATE TABLE IF NOT EXISTS tickets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                image_path TEXT,
                status TEXT NOT NULL DEFAULT 'Submitted'
                    CHECK (status IN ('Submitted', 'In-Progress', 'Resolved', 'Closed')),
                priority TEXT NOT NULL DEFAULT 'Medium'
                    CHECK (priority IN ('Low', 'Medium', 'High', 'Critical')),
                internal_notes TEXT,
                assigned_to INTEGER,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
                FOREIGN KEY (assigned_to) REFERENCES users (id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS security_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                source_ip TEXT NOT NULL,
                user_agent TEXT,
                payload TEXT NOT NULL,
                matched_pattern TEXT,
                event_type TEXT NOT NULL
                    CHECK (event_type IN ('SQLI', 'XSS', 'SUSPICIOUS_INPUT', 'BRUTE_FORCE')),
                request_path TEXT,
                request_method TEXT,
                is_acknowledged INTEGER NOT NULL DEFAULT 0
                    CHECK (is_acknowledged IN (0, 1)),
                acknowledged_by INTEGER,
                acknowledged_at TEXT,
                FOREIGN KEY (acknowledged_by) REFERENCES users (id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                username TEXT NOT NULL DEFAULT '__legacy_ip_only__',
                device_hash TEXT,
                failed_count INTEGER NOT NULL DEFAULT 0,
                first_attempt TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                blocked_until TEXT,
                last_attempt_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (ip_address, username)
            );

            CREATE TABLE IF NOT EXISTS ticket_status_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ticket_id INTEGER NOT NULL,
                old_status TEXT,
                new_status TEXT NOT NULL,
                changed_by INTEGER,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (ticket_id) REFERENCES tickets (id) ON DELETE CASCADE,
                FOREIGN KEY (changed_by) REFERENCES users (id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_user_id INTEGER,
                action TEXT NOT NULL,
                target_type TEXT NOT NULL,
                target_id INTEGER,
                details TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (actor_user_id) REFERENCES users (id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS security_settings (
                setting_key TEXT PRIMARY KEY,
                setting_value TEXT NOT NULL,
                updated_by INTEGER,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (updated_by) REFERENCES users (id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                expires_at TEXT NOT NULL,
                used_at TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS ticket_comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ticket_id INTEGER NOT NULL,
                user_id INTEGER,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (ticket_id) REFERENCES tickets (id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS pending_user_registrations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                verification_code_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS login_mfa_challenges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                challenge_token_hash TEXT NOT NULL UNIQUE,
                verification_code_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_tickets_user_id
                ON tickets (user_id);
            CREATE INDEX IF NOT EXISTS idx_tickets_status_priority
                ON tickets (status, priority);
            CREATE INDEX IF NOT EXISTS idx_security_logs_timestamp
                ON security_logs (timestamp);
            CREATE INDEX IF NOT EXISTS idx_security_logs_event_type
                ON security_logs (event_type);
            CREATE INDEX IF NOT EXISTS idx_security_logs_type_time
                ON security_logs (event_type, timestamp);
            CREATE INDEX IF NOT EXISTS idx_security_logs_source_ip
                ON security_logs (source_ip);
            CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_address
                ON login_attempts (ip_address);
            CREATE INDEX IF NOT EXISTS idx_ticket_status_history_ticket_id
                ON ticket_status_history (ticket_id);
            CREATE INDEX IF NOT EXISTS idx_audit_logs_target
                ON audit_logs (target_type, target_id);
            CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_hash
                ON password_reset_tokens (token_hash);
            CREATE INDEX IF NOT EXISTS idx_ticket_comments_ticket
                ON ticket_comments (ticket_id, created_at);
            CREATE INDEX IF NOT EXISTS idx_pending_registration_expiry
                ON pending_user_registrations (expires_at);
            CREATE INDEX IF NOT EXISTS idx_login_mfa_user_expiry
                ON login_mfa_challenges (user_id, expires_at);
            """
        )
        _ensure_column(
            connection,
            "users",
            "email_verified",
            "ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 1 CHECK (email_verified IN (0, 1))",
        )
        _ensure_column(
            connection,
            "users",
            "last_login",
            "ALTER TABLE users ADD COLUMN last_login TEXT",
        )
        _ensure_column(
            connection,
            "security_logs",
            "matched_pattern",
            "ALTER TABLE security_logs ADD COLUMN matched_pattern TEXT",
        )
        _ensure_column(
            connection,
            "login_attempts",
            "first_attempt",
            "ALTER TABLE login_attempts ADD COLUMN first_attempt TEXT",
        )
        connection.execute(
            """
            UPDATE login_attempts
            SET first_attempt = COALESCE(first_attempt, last_attempt_at, created_at, CURRENT_TIMESTAMP)
            WHERE first_attempt IS NULL
            """
        )
        _migrate_login_attempts_composite_key(connection)
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_address "
            "ON login_attempts (ip_address)"
        )
        _ensure_column(
            connection,
            "tickets",
            "assigned_to",
            "ALTER TABLE tickets ADD COLUMN assigned_to INTEGER REFERENCES users (id) ON DELETE SET NULL",
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_tickets_assigned_to ON tickets (assigned_to)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_security_logs_type_time "
            "ON security_logs (event_type, timestamp)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_security_logs_source_ip "
            "ON security_logs (source_ip)"
        )
        _ensure_column(
            connection,
            "security_logs",
            "is_acknowledged",
            "ALTER TABLE security_logs ADD COLUMN is_acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (is_acknowledged IN (0, 1))",
        )
        _ensure_column(
            connection,
            "security_logs",
            "acknowledged_by",
            "ALTER TABLE security_logs ADD COLUMN acknowledged_by INTEGER",
        )
        _ensure_column(
            connection,
            "security_logs",
            "acknowledged_at",
            "ALTER TABLE security_logs ADD COLUMN acknowledged_at TEXT",
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_security_logs_acknowledged
                ON security_logs (is_acknowledged)
            """
        )
        connection.execute(
            """
            INSERT OR IGNORE INTO security_settings (setting_key, setting_value)
            VALUES (?, ?)
            """,
            ("login_failure_limit", "5"),
        )
        connection.execute(
            """
            INSERT OR IGNORE INTO security_settings (setting_key, setting_value)
            VALUES (?, ?)
            """,
            ("login_lock_minutes", "15"),
        )
        connection.execute(
            """
            INSERT OR IGNORE INTO security_settings (setting_key, setting_value)
            VALUES (?, ?)
            """,
            ("login_attempt_window_minutes", "15"),
        )
        connection.commit()


def execute_write(query, parameters=(), db_path=DEFAULT_DATABASE_PATH):
    with closing(get_db_connection(db_path)) as connection:
        cursor = connection.execute(query, parameters)
        connection.commit()
        return cursor.lastrowid


def fetch_all(query, parameters=(), db_path=DEFAULT_DATABASE_PATH):
    with closing(get_db_connection(db_path)) as connection:
        rows = connection.execute(query, parameters).fetchall()
        return [dict(row) for row in rows]


def _ensure_column(connection, table_name, column_name, alter_sql):
    columns = {
        row[1]
        for row in connection.execute(f"PRAGMA table_info({table_name})").fetchall()
    }
    if column_name not in columns:
        connection.execute(alter_sql)


def _migrate_login_attempts_composite_key(connection):
    """Replace legacy IP-only uniqueness without carrying global lockouts forward."""
    columns = {
        row[1]
        for row in connection.execute("PRAGMA table_info(login_attempts)").fetchall()
    }
    if "username" not in columns:
        connection.execute(
            "ALTER TABLE login_attempts ADD COLUMN username TEXT NOT NULL "
            "DEFAULT '__legacy_ip_only__'"
        )
        columns.add("username")
    if "device_hash" not in columns:
        connection.execute("ALTER TABLE login_attempts ADD COLUMN device_hash TEXT")
        columns.add("device_hash")

    has_composite_unique = False
    for index in connection.execute("PRAGMA index_list(login_attempts)").fetchall():
        if not index[2]:
            continue
        indexed_columns = [
            row[2]
            for row in connection.execute(
                f"PRAGMA index_info({index[1]})"
            ).fetchall()
        ]
        if indexed_columns == ["ip_address", "username"]:
            has_composite_unique = True
            break
    if has_composite_unique:
        return

    connection.execute("ALTER TABLE login_attempts RENAME TO login_attempts_legacy")
    connection.execute(
        """
        CREATE TABLE login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            username TEXT NOT NULL DEFAULT '__legacy_ip_only__',
            device_hash TEXT,
            failed_count INTEGER NOT NULL DEFAULT 0,
            first_attempt TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            blocked_until TEXT,
            last_attempt_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE (ip_address, username)
        )
        """
    )
    username_expr = (
        "COALESCE(NULLIF(username, ''), '__legacy_ip_only__')"
        if "username" in columns
        else "'__legacy_ip_only__'"
    )
    device_expr = "device_hash" if "device_hash" in columns else "NULL"
    connection.execute(
        f"""
        INSERT OR IGNORE INTO login_attempts (
            id, ip_address, username, device_hash, failed_count, first_attempt,
            blocked_until, last_attempt_at, created_at, updated_at
        )
        SELECT id, ip_address, {username_expr}, {device_expr}, failed_count,
               first_attempt, blocked_until, last_attempt_at, created_at, updated_at
        FROM login_attempts_legacy
        """
    )
    connection.execute("DROP TABLE login_attempts_legacy")
