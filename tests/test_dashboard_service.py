import csv
import io
import tempfile
import unittest
from pathlib import Path

from app.dashboard.service import (
    acknowledge_security_log,
    export_security_logs_csv,
    get_admin_dashboard_metrics,
    get_security_event_counts,
    get_security_logs,
    get_security_settings,
    get_student_dashboard_metrics,
    update_security_settings,
    iter_security_logs_csv,
)
from app.models import execute_write, fetch_all, init_db
from app.security.middleware import log_security_event


class DashboardServiceTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "secure_helpdesk.db"
        init_db(self.db_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_security_event_counts_group_by_date_and_event_type(self):
        log_security_event(
            self.db_path,
            "127.0.0.1",
            "UnitTest",
            "' OR 1=1 --",
            "SQLI",
            "/auth/login",
            "POST",
        )
        log_security_event(
            self.db_path,
            "127.0.0.2",
            "UnitTest",
            "<script>alert(1)</script>",
            "XSS",
            "/tickets/new",
            "POST",
            matched_pattern=r"\bjavascript\s*:",
        )

        rows = get_security_event_counts(self.db_path)

        self.assertEqual(len(rows), 2)
        self.assertEqual({row["event_type"] for row in rows}, {"SQLI", "XSS"})
        self.assertTrue(all("event_date" in row for row in rows))
        self.assertTrue(all(row["event_count"] == 1 for row in rows))

    def test_security_logs_export_as_csv(self):
        log_security_event(
            self.db_path,
            "127.0.0.1",
            "UnitTest",
            "javascript:alert(1)",
            "XSS",
            "/tickets/new",
            "POST",
        )

        csv_text = export_security_logs_csv(self.db_path)
        rows = list(csv.DictReader(io.StringIO(csv_text)))

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["source_ip"], "127.0.0.1")
        self.assertEqual(rows[0]["event_type"], "XSS")
        self.assertEqual(rows[0]["payload"], "javascript:alert(1)")

    def test_security_csv_iterator_streams_header_and_rows(self):
        log_security_event(
            self.db_path,
            "127.0.0.8",
            "UnitTest",
            "sample event",
            "SUSPICIOUS_INPUT",
            "/tickets/new",
            "POST",
        )
        chunks = iter_security_logs_csv(self.db_path, batch_size=1)
        self.assertTrue(iter(chunks) is chunks)
        content = list(chunks)
        self.assertEqual(len(content), 2)
        self.assertIn("timestamp,source_ip", content[0])
        self.assertIn("127.0.0.8", content[1])

    def test_security_logs_export_includes_matched_pattern(self):
        log_security_event(
            self.db_path,
            "127.0.0.5",
            "UnitTest",
            "redacted sample input",
            "SUSPICIOUS_INPUT",
            "/tickets/new",
            "POST",
            matched_pattern="sample-rule-id",
        )

        rows = list(csv.DictReader(io.StringIO(export_security_logs_csv(self.db_path))))

        self.assertEqual(rows[0]["matched_pattern"], "sample-rule-id")

    def test_security_logs_support_search_and_pagination(self):
        for index in range(3):
            log_security_event(
                self.db_path,
                f"10.0.0.{index}",
                "UnitTest",
                "UNION SELECT",
                "SQLI",
                f"/probe/{index}",
                "GET",
            )

        result = get_security_logs(
            self.db_path,
            search="10.0.0.1",
            event_type="SQLI",
            page=1,
            per_page=2,
        )

        self.assertEqual(result["total"], 1)
        self.assertEqual(len(result["rows"]), 1)
        self.assertEqual(result["rows"][0]["source_ip"], "10.0.0.1")

    def test_security_logs_invalid_page_uses_default(self):
        log_security_event(
            self.db_path,
            "10.0.0.1",
            "UnitTest",
            "UNION SELECT",
            "SQLI",
            "/probe",
            "GET",
        )

        result = get_security_logs(self.db_path, page="abc", per_page="bad")

        self.assertEqual(result["page"], 1)
        self.assertEqual(result["per_page"], 20)
        self.assertEqual(result["total"], 1)

    def test_security_csv_export_is_not_limited_to_first_100_rows(self):
        for index in range(105):
            log_security_event(
                self.db_path,
                f"10.0.1.{index}",
                "UnitTest",
                "UNION SELECT",
                "SQLI",
                f"/probe/{index}",
                "GET",
            )

        csv_text = export_security_logs_csv(self.db_path)
        rows = list(csv.DictReader(io.StringIO(csv_text)))

        self.assertEqual(len(rows), 105)

    def test_security_csv_export_supports_date_range(self):
        execute_write(
            """
            INSERT INTO security_logs (timestamp, source_ip, user_agent, payload, event_type)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("2026-06-01 10:00:00", "10.0.0.1", "UA", "old", "SQLI"),
            self.db_path,
        )
        execute_write(
            """
            INSERT INTO security_logs (timestamp, source_ip, user_agent, payload, event_type)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("2026-06-18 10:00:00", "10.0.0.2", "UA", "new", "XSS"),
            self.db_path,
        )

        csv_text = export_security_logs_csv(
            self.db_path,
            start_date="2026-06-18",
            end_date="2026-06-18",
        )

        self.assertIn("10.0.0.2", csv_text)
        self.assertNotIn("10.0.0.1", csv_text)

    def test_security_log_can_be_acknowledged_and_audited(self):
        admin_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("admin", "admin@example.edu", "hash", "admin"),
            self.db_path,
        )
        log_id = execute_write(
            """
            INSERT INTO security_logs (source_ip, user_agent, payload, event_type)
            VALUES (?, ?, ?, ?)
            """,
            ("10.0.0.9", "UA", "payload", "SQLI"),
            self.db_path,
        )

        acknowledge_security_log(self.db_path, log_id, admin_id)

        rows = fetch_all(
            "SELECT is_acknowledged, acknowledged_by FROM security_logs WHERE id = ?",
            (log_id,),
            self.db_path,
        )
        audits = fetch_all(
            "SELECT action, target_type, target_id FROM audit_logs WHERE target_id = ?",
            (log_id,),
            self.db_path,
        )
        self.assertEqual(rows[0]["is_acknowledged"], 1)
        self.assertEqual(rows[0]["acknowledged_by"], admin_id)
        self.assertEqual(audits[0]["action"], "security_log.acknowledge")

    def test_security_settings_can_be_updated(self):
        admin_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("admin", "admin@example.edu", "hash", "admin"),
            self.db_path,
        )

        update_security_settings(
            self.db_path,
            failure_limit=7,
            lock_minutes=20,
            actor_user_id=admin_id,
            window_minutes=30,
        )

        settings = get_security_settings(self.db_path)
        self.assertEqual(settings["login_failure_limit"], "7")
        self.assertEqual(settings["login_lock_minutes"], "20")
        self.assertEqual(settings["login_attempt_window_minutes"], "30")

    def test_admin_dashboard_metrics_count_tickets_and_security_events(self):
        user_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("student1", "student1@example.edu", "hash", "student"),
            self.db_path,
        )
        execute_write(
            """
            INSERT INTO tickets (user_id, title, category, description, status, priority)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (user_id, "Router down", "Network", "Lab router offline", "Submitted", "Critical"),
            self.db_path,
        )
        log_security_event(
            self.db_path,
            "127.0.0.9",
            "UnitTest",
            "' OR 1=1 --",
            "SQLI",
            "/auth/login",
            "POST",
        )

        metrics = get_admin_dashboard_metrics(self.db_path)

        self.assertEqual(metrics["total_tickets"], 1)
        self.assertEqual(metrics["unresolved_tickets"], 1)
        self.assertEqual(metrics["critical_tickets"], 1)
        self.assertEqual(metrics["security_events"], 1)

    def test_student_dashboard_metrics_are_scoped_to_user(self):
        first_user_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("student1", "student1@example.edu", "hash", "student"),
            self.db_path,
        )
        second_user_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("student2", "student2@example.edu", "hash", "student"),
            self.db_path,
        )
        execute_write(
            """
            INSERT INTO tickets (user_id, title, category, description, status, priority)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (first_user_id, "WiFi", "Network", "Slow WiFi", "In-Progress", "Medium"),
            self.db_path,
        )
        execute_write(
            """
            INSERT INTO tickets (user_id, title, category, description, status, priority)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (second_user_id, "Printer", "Printer", "Printer jam", "Submitted", "Low"),
            self.db_path,
        )

        metrics = get_student_dashboard_metrics(self.db_path, first_user_id)

        self.assertEqual(metrics["active_tickets"], 1)
        self.assertEqual(metrics["total_tickets"], 1)
        self.assertEqual(metrics["recent_tickets"][0]["title"], "WiFi")
