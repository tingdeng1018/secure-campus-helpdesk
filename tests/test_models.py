import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from app.models import execute_write, fetch_all, init_db


def table_names(db_path):
    with closing(sqlite3.connect(db_path)) as connection:
        rows = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    return {row[0] for row in rows}


def table_columns(db_path, table_name):
    with closing(sqlite3.connect(db_path)) as connection:
        rows = connection.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {row[1] for row in rows}


class ModelsTestCase(unittest.TestCase):
    def test_init_db_creates_required_security_helpdesk_tables(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"

            init_db(db_path)

            self.assertTrue(
                {
                    "users",
                    "tickets",
                    "security_logs",
                    "login_attempts",
                }.issubset(table_names(db_path))
            )

            self.assertTrue(
                {"username", "email", "password_hash", "role", "last_login"}.issubset(
                    table_columns(db_path, "users")
                )
            )
            self.assertTrue(
                {
                    "user_id",
                    "title",
                    "category",
                    "description",
                    "image_path",
                    "status",
                    "priority",
                }.issubset(table_columns(db_path, "tickets"))
            )
            self.assertTrue(
                {"source_ip", "user_agent", "payload", "matched_pattern", "event_type"}.issubset(
                    table_columns(db_path, "security_logs")
                )
            )
            self.assertTrue(
                {
                    "ip_address", "username", "device_hash", "failed_count",
                    "first_attempt", "blocked_until",
                }.issubset(
                    table_columns(db_path, "login_attempts")
                )
            )
            self.assertTrue(
                {
                    "ticket_status_history",
                    "audit_logs",
                    "security_settings",
                    "password_reset_tokens",
                }.issubset(table_names(db_path))
            )
            self.assertTrue(
                {"ticket_id", "old_status", "new_status", "changed_by", "created_at"}.issubset(
                    table_columns(db_path, "ticket_status_history")
                )
            )
            self.assertTrue(
                {"actor_user_id", "action", "target_type", "target_id", "created_at"}.issubset(
                    table_columns(db_path, "audit_logs")
                )
            )
            self.assertTrue(
                {"is_acknowledged", "acknowledged_by", "acknowledged_at"}.issubset(
                    table_columns(db_path, "security_logs")
                )
            )
            self.assertTrue(
                {"setting_key", "setting_value", "updated_by", "updated_at"}.issubset(
                    table_columns(db_path, "security_settings")
                )
            )

    def test_parameterized_helpers_insert_and_fetch_rows(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)

            execute_write(
                """
                INSERT INTO users (username, email, password_hash, role)
                VALUES (?, ?, ?, ?)
                """,
                ("alice", "alice@example.edu", "hashed-password", "student"),
                db_path,
            )

            rows = fetch_all(
                "SELECT username, email FROM users WHERE username = ?",
                ("alice",),
                db_path,
            )

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["email"], "alice@example.edu")

    def test_init_db_migrates_existing_security_logs_acknowledgement_columns(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            with closing(sqlite3.connect(db_path)) as connection:
                connection.executescript(
                    """
                    CREATE TABLE security_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        source_ip TEXT NOT NULL,
                        user_agent TEXT,
                        payload TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        request_path TEXT,
                        request_method TEXT
                    );
                    """
                )
                connection.commit()

            init_db(db_path)

            self.assertTrue(
                {"is_acknowledged", "acknowledged_by", "acknowledged_at", "matched_pattern"}.issubset(
                    table_columns(db_path, "security_logs")
                )
            )

    def test_init_db_upgrades_existing_login_attempts_and_user_columns(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            with closing(sqlite3.connect(db_path)) as connection:
                connection.executescript(
                    """
                    CREATE TABLE users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT NOT NULL UNIQUE,
                        email TEXT NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL,
                        role TEXT NOT NULL DEFAULT 'student',
                        full_name TEXT,
                        is_active INTEGER NOT NULL DEFAULT 1,
                        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                    );
                    CREATE TABLE login_attempts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ip_address TEXT NOT NULL UNIQUE,
                        failed_count INTEGER NOT NULL DEFAULT 0,
                        blocked_until TEXT,
                        last_attempt_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                    );
                    INSERT INTO login_attempts (ip_address) VALUES ('127.0.0.1');
                    """
                )
                connection.commit()

            init_db(db_path)

            self.assertIn("last_login", table_columns(db_path, "users"))
            self.assertIn("first_attempt", table_columns(db_path, "login_attempts"))
            migrated_attempt = fetch_all(
                "SELECT first_attempt FROM login_attempts WHERE ip_address = ?",
                ("127.0.0.1",),
                db_path,
            )[0]
            self.assertTrue(migrated_attempt["first_attempt"])
            legacy = fetch_all(
                "SELECT username FROM login_attempts WHERE ip_address = ?",
                ("127.0.0.1",),
                db_path,
            )
            self.assertEqual(legacy[0]["username"], "__legacy_ip_only__")

    def test_old_ip_only_lockout_is_migrated_without_global_unique_key(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "legacy.db"
            with closing(sqlite3.connect(db_path)) as connection:
                connection.executescript(
                    """
                    CREATE TABLE login_attempts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ip_address TEXT NOT NULL UNIQUE,
                        failed_count INTEGER NOT NULL DEFAULT 0,
                        first_attempt TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        blocked_until TEXT,
                        last_attempt_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                    );
                    INSERT INTO login_attempts (ip_address, failed_count, blocked_until)
                    VALUES ('10.1.1.1', 5, '2099-01-01T00:00:00');
                    """
                )
                connection.commit()

            init_db(db_path)

            with closing(sqlite3.connect(db_path)) as connection:
                indexes = connection.execute(
                    "PRAGMA index_list(login_attempts)"
                ).fetchall()
                unique_columns = []
                for index in indexes:
                    if index[2]:
                        unique_columns.append(
                            [
                                column[2]
                                for column in connection.execute(
                                    f"PRAGMA index_info({index[1]})"
                                ).fetchall()
                            ]
                        )
            self.assertIn(["ip_address", "username"], unique_columns)
            self.assertNotIn(["ip_address"], unique_columns)

    def test_database_uses_wal_mode_and_security_log_indexes(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)
            with closing(sqlite3.connect(db_path)) as connection:
                journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
                indexes = {
                    row[1]
                    for row in connection.execute(
                        "PRAGMA index_list(security_logs)"
                    ).fetchall()
                }
            self.assertEqual(journal_mode.lower(), "wal")
            self.assertIn("idx_security_logs_type_time", indexes)
            self.assertIn("idx_security_logs_source_ip", indexes)
