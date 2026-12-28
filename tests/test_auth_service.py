import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path

from app.auth.service import authenticate_user, is_ip_blocked, record_failed_login
from app.models import execute_write, fetch_all, init_db


def accepts_password(password, password_hash):
    return password == password_hash


def raises_for_invalid_hash(password, password_hash):
    raise ValueError("Invalid salt")


class AuthServiceTestCase(unittest.TestCase):
    def test_failed_login_increments_ip_failure_count(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)

            result = authenticate_user(
                db_path=db_path,
                username="missing",
                password="wrong",
                ip_address="10.0.0.1",
                password_checker=accepts_password,
            )

            rows = fetch_all(
                "SELECT failed_count, blocked_until FROM login_attempts WHERE ip_address = ?",
                ("10.0.0.1",),
                db_path,
            )
            self.assertFalse(result["authenticated"])
            self.assertEqual(result["message"], "用户名或密码错误")
            self.assertEqual(rows[0]["failed_count"], 1)
            self.assertIsNone(rows[0]["blocked_until"])

    def test_ip_is_locked_after_five_failed_attempts(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)
            now = datetime(2026, 5, 19, 12, 0, 0)

            for _ in range(5):
                record_failed_login(
                    db_path=db_path,
                    ip_address="10.0.0.2",
                    failure_limit=5,
                    lock_minutes=15,
                    now=now,
                )

            self.assertTrue(is_ip_blocked(db_path, "10.0.0.2", now=now))
            rows = fetch_all(
                "SELECT failed_count, blocked_until FROM login_attempts WHERE ip_address = ?",
                ("10.0.0.2",),
                db_path,
            )
            self.assertEqual(rows[0]["failed_count"], 5)
            self.assertEqual(rows[0]["blocked_until"], "2026-05-19T12:15:00")

    def test_failure_count_restarts_after_configured_window(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)
            first = datetime(2026, 5, 19, 12, 0, 0)
            record_failed_login(db_path, "10.0.0.22", window_minutes=5, now=first)
            record_failed_login(
                db_path,
                "10.0.0.22",
                window_minutes=5,
                now=first + timedelta(minutes=6),
            )

            rows = fetch_all(
                "SELECT failed_count, first_attempt FROM login_attempts WHERE ip_address = ?",
                ("10.0.0.22",),
                db_path,
            )
            self.assertEqual(rows[0]["failed_count"], 1)
            self.assertEqual(rows[0]["first_attempt"], "2026-05-19T12:06:00")

    def test_successful_login_resets_failed_attempts(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)
            execute_write(
                """
                INSERT INTO users (username, email, password_hash, role)
                VALUES (?, ?, ?, ?)
                """,
                ("alice", "alice@example.edu", "correct", "student"),
                db_path,
            )
            record_failed_login(db_path, "10.0.0.3", username="alice")

            result = authenticate_user(
                db_path=db_path,
                username="alice",
                password="correct",
                ip_address="10.0.0.3",
                password_checker=accepts_password,
            )

            rows = fetch_all(
                "SELECT failed_count, blocked_until FROM login_attempts WHERE ip_address = ? AND username = ?",
                ("10.0.0.3", "alice"),
                db_path,
            )
            self.assertTrue(result["authenticated"])
            self.assertEqual(result["user"]["username"], "alice")
            self.assertEqual(rows[0]["failed_count"], 0)
            self.assertIsNone(rows[0]["blocked_until"])

    def test_successful_login_accepts_email_identifier(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)
            execute_write(
                """
                INSERT INTO users (username, email, password_hash, role)
                VALUES (?, ?, ?, ?)
                """,
                ("alice", "alice@example.edu", "correct", "student"),
                db_path,
            )

            result = authenticate_user(
                db_path=db_path,
                username="alice@example.edu",
                password="correct",
                ip_address="10.0.0.30",
                password_checker=accepts_password,
            )

            self.assertTrue(result["authenticated"])
            self.assertEqual(result["user"]["username"], "alice")

    def test_blocked_ip_is_rejected_before_password_check(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)
            now = datetime(2026, 5, 19, 12, 0, 0)
            execute_write(
                """
                INSERT INTO login_attempts (
                    ip_address,
                    username,
                    failed_count,
                    blocked_until,
                    last_attempt_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    "10.0.0.4",
                    "alice",
                    5,
                    (now + timedelta(minutes=15)).isoformat(timespec="seconds"),
                    now.isoformat(timespec="seconds"),
                    now.isoformat(timespec="seconds"),
                ),
                db_path,
            )

            result = authenticate_user(
                db_path=db_path,
                username="alice",
                password="correct",
                ip_address="10.0.0.4",
                password_checker=accepts_password,
                now=now,
            )

            self.assertFalse(result["authenticated"])
            self.assertTrue(result["blocked"])
            self.assertEqual(result["message"], "登录尝试过多，请稍后再试")

    def test_invalid_password_hash_returns_generic_error(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)
            execute_write(
                """
                INSERT INTO users (username, email, password_hash, role)
                VALUES (?, ?, ?, ?)
                """,
                ("alice", "alice@example.edu", "bad-hash", "student"),
                db_path,
            )

            result = authenticate_user(
                db_path=db_path,
                username="alice",
                password="correct",
                ip_address="10.0.0.5",
                password_checker=raises_for_invalid_hash,
            )

            rows = fetch_all(
                "SELECT failed_count FROM login_attempts WHERE ip_address = ?",
                ("10.0.0.5",),
                db_path,
            )
            self.assertFalse(result["authenticated"])
            self.assertEqual(result["message"], "用户名或密码错误")
            self.assertEqual(rows[0]["failed_count"], 1)

    def test_shared_nat_ip_lockout_is_scoped_to_account(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)
            for _ in range(5):
                record_failed_login(
                    db_path,
                    "10.20.30.40",
                    username="student-one",
                    device_hash="device-hash-one",
                )

            self.assertTrue(is_ip_blocked(db_path, "10.20.30.40", "student-one"))
            self.assertFalse(is_ip_blocked(db_path, "10.20.30.40", "student-two"))
            record_failed_login(
                db_path,
                "10.20.30.40",
                username="student-two",
                device_hash="device-hash-two",
            )
            rows = fetch_all(
                "SELECT username, failed_count FROM login_attempts WHERE ip_address = ? ORDER BY username",
                ("10.20.30.40",),
                db_path,
            )
            self.assertEqual(
                [(row["username"], row["failed_count"]) for row in rows],
                [("student-one", 5), ("student-two", 1)],
            )

    def test_username_and_email_share_the_same_account_lock(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)
            execute_write(
                "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
                ("alice", "alice@example.edu", "correct", "student"),
                db_path,
            )
            for _ in range(5):
                result = authenticate_user(
                    db_path,
                    "alice@example.edu",
                    "wrong",
                    "10.0.0.90",
                    password_checker=accepts_password,
                )
            self.assertTrue(result["blocked"])
            blocked = authenticate_user(
                db_path,
                "alice",
                "correct",
                "10.0.0.90",
                password_checker=accepts_password,
            )
            self.assertTrue(blocked["blocked"])
            attempts = fetch_all(
                "SELECT username, failed_count FROM login_attempts WHERE ip_address = ?",
                ("10.0.0.90",),
                db_path,
            )
            self.assertEqual(attempts[0]["username"], "alice")
            self.assertEqual(attempts[0]["failed_count"], 5)

    def test_concurrent_failures_are_counted_without_lost_updates(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)

            def record_failure(_):
                return record_failed_login(
                    db_path,
                    "10.20.30.50",
                    failure_limit=100,
                    username="student-one",
                )

            with ThreadPoolExecutor(max_workers=8) as executor:
                list(executor.map(record_failure, range(24)))

            rows = fetch_all(
                "SELECT failed_count FROM login_attempts WHERE ip_address = ? AND username = ?",
                ("10.20.30.50", "student-one"),
                db_path,
            )
            self.assertEqual(rows[0]["failed_count"], 24)

    def test_ip_remains_blocked_until_timeout_expires(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)
            now = datetime(2026, 5, 25, 10, 0, 0)

            for _ in range(5):
                record_failed_login(
                    db_path=db_path,
                    ip_address="192.168.1.1",
                    failure_limit=5,
                    lock_minutes=15,
                    now=now,
                )

            # Still blocked at 14 minutes later
            still_blocked_time = datetime(2026, 5, 25, 10, 14, 0)
            self.assertTrue(
                is_ip_blocked(db_path, "192.168.1.1", now=still_blocked_time)
            )

            # Unblocked at 16 minutes later
            unblocked_time = datetime(2026, 5, 25, 10, 16, 0)
            self.assertFalse(
                is_ip_blocked(db_path, "192.168.1.1", now=unblocked_time)
            )
