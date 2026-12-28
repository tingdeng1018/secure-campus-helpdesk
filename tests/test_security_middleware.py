import tempfile
import unittest
from pathlib import Path

from app.models import fetch_all, init_db
from app.security.middleware import detect_malicious_payload, log_security_event


class SecurityMiddlewareTestCase(unittest.TestCase):
    def test_sql_keywords_in_ticket_description_are_not_sql_injection_signals(self):
        result = detect_malicious_payload(
            [("description", "The error says SELECT query failed; compare x = y")]
        )
        self.assertIsNone(result)

    def test_encoded_literal_angle_brackets_are_not_xss_by_themselves(self):
        result = detect_malicious_payload(
            [("description", "The value is &lt; 10 and &gt; 2")]
        )
        self.assertIsNone(result)

    def test_authentication_routes_keep_strict_sql_injection_detection(self):
        result = detect_malicious_payload(
            [("username", "UNION SELECT username")], strict_sqli=True
        )
        self.assertEqual(result["event_type"], "SQLI")

    def test_html_entity_encoded_xss_stays_detectable_in_ticket_text(self):
        result = detect_malicious_payload(
            [("description", "&lt;script&gt;alert(1)&lt;/script&gt;")]
        )
        self.assertEqual(result["event_type"], "XSS")

    def test_detects_sql_injection_payload(self):
        result = detect_malicious_payload(["normal", "' OR 1=1 --"])

        self.assertIsNotNone(result)
        self.assertEqual(result["event_type"], "SQLI")
        self.assertEqual(result["payload"], "' OR 1=1 --")
        self.assertTrue(result["matched_pattern"])

    def test_detects_xss_payload(self):
        result = detect_malicious_payload(["<script>alert(1)</script>"])

        self.assertIsNotNone(result)
        self.assertEqual(result["event_type"], "XSS")

    def test_detects_entity_encoded_xss_payload(self):
        result = detect_malicious_payload(["&lt;script&gt;alert(1)&lt;/script&gt;"])

        self.assertIsNotNone(result)
        self.assertEqual(result["event_type"], "XSS")

    def test_detects_fullwidth_bracket_xss_payload(self):
        result = detect_malicious_payload(["＜script＞alert(1)＜/script＞"])

        self.assertIsNotNone(result)
        self.assertEqual(result["event_type"], "XSS")

    def test_detects_hex_style_sql_payload(self):
        result = detect_malicious_payload(["0x554e494f4e2053454c454354"])

        self.assertIsNotNone(result)
        self.assertEqual(result["event_type"], "SQLI")

    def test_detects_double_encoded_xss_payload(self):
        result = detect_malicious_payload(["%25253Cscript%25253Ealert(1)%25253C/script%25253E"])

        self.assertIsNotNone(result)
        self.assertEqual(result["event_type"], "XSS")

    def test_detects_unicode_escape_xss_payload(self):
        result = detect_malicious_payload([r"%u003cscript%u003ealert(1)%u003c/script%u003e"])

        self.assertIsNotNone(result)
        self.assertEqual(result["event_type"], "XSS")

    def test_detects_sql_tokens_split_by_comments(self):
        result = detect_malicious_payload(["UN/**/ION /*! SELECT */ 1"])

        self.assertIsNotNone(result)
        self.assertEqual(result["event_type"], "SQLI")

    def test_safe_plain_language_about_deleting_files_is_not_flagged(self):
        result = detect_malicious_payload(["Please delete the old files and update the ticket description"])

        self.assertIsNone(result)

    def test_safe_text_is_not_flagged(self):
        result = detect_malicious_payload(["Projector display is not working"])

        self.assertIsNone(result)

    def test_security_event_is_written_with_parameterized_helper(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)

            log_security_event(
                db_path=db_path,
                source_ip="127.0.0.1",
                user_agent="UnitTest",
                payload="<script>alert(1)</script>",
                event_type="XSS",
                request_path="/tickets/new",
                request_method="POST",
                matched_pattern=r"<\s*script\b",
            )

            rows = fetch_all(
                "SELECT source_ip, payload, event_type, matched_pattern FROM security_logs",
                (),
                db_path,
            )

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["source_ip"], "127.0.0.1")
            self.assertEqual(rows[0]["event_type"], "XSS")
            self.assertEqual(rows[0]["matched_pattern"], r"<\s*script\b")

    def test_security_log_payload_is_redacted_and_truncated(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)

            log_security_event(
                db_path=db_path,
                source_ip="127.0.0.1",
                user_agent="UnitTest",
                payload="password=Secret123! token=abc123&details=" + "x" * 600,
                event_type="SUSPICIOUS_INPUT",
                request_path="/auth/login",
                request_method="POST",
            )

            rows = fetch_all("SELECT payload FROM security_logs", (), db_path)

            self.assertIn("password=[REDACTED]", rows[0]["payload"])
            self.assertIn("token=[REDACTED]", rows[0]["payload"])
            self.assertIn("[truncated]", rows[0]["payload"])
            self.assertLessEqual(len(rows[0]["payload"]), 514)

    def test_security_log_redacts_spaced_password_payload(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)

            log_security_event(
                db_path=db_path,
                source_ip="127.0.0.1",
                user_agent="UnitTest",
                payload="password=' OR 1=1 -- sensitive-value",
                event_type="SQLI",
                request_path="/auth/login",
                request_method="POST",
            )
            rows = fetch_all("SELECT payload FROM security_logs", (), db_path)

            self.assertEqual(rows[0]["payload"], "password=[REDACTED]")
