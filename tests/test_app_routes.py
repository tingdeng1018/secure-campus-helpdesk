import tempfile
import unittest
import re
from importlib.util import find_spec
from pathlib import Path

from app import create_app
from app.models import execute_write, fetch_all
from app.tickets.service import add_ticket_comment, create_ticket


def csrf_token_from(response):
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
    if not match:
        raise AssertionError("CSRF token not found in response")
    return match.group(1).decode("utf-8")


@unittest.skipIf(find_spec("flask") is None, "Flask is not installed")
class AppRoutesTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "secure_helpdesk.db"

        class TestConfig:
            SECRET_KEY = "test-secret"
            DATABASE_PATH = self.db_path
            UPLOAD_FOLDER = Path(self.temp_dir.name) / "uploads"
            MAX_CONTENT_LENGTH = 5 * 1024 * 1024
            BCRYPT_LOG_ROUNDS = 12
            LOGIN_FAILURE_LIMIT = 5
            LOGIN_LOCK_MINUTES = 15
            TESTING = True

        self.app = create_app(TestConfig)
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_home_redirects_to_login(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/auth/login")

    def test_security_events_api_requires_admin_session(self):
        response = self.client.get("/dashboard/api/security-events")

        self.assertEqual(response.status_code, 403)

    def test_security_csv_export_sets_download_header_for_admin(self):
        admin_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("admin", "admin@example.edu", "hash", "admin"),
            self.db_path,
        )
        with self.client.session_transaction() as session:
            session["role"] = "admin"
            session["user_id"] = admin_id
            session["username"] = "admin"

        response = self.client.get("/dashboard/security-logs.csv")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "text/csv")
        self.assertIn(
            "attachment; filename=security_logs.csv",
            response.headers["Content-Disposition"],
        )

    def test_login_page_contains_csrf_token(self):
        response = self.client.get("/auth/login")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'name="csrf_token"', response.data)
        self.assertIn(b'href="/auth/register"', response.data)
        self.assertIn(b"Register with your TARUMT email", response.data)
        self.assertIn(b"Username or registered email", response.data)
        self.assertNotIn(b"Keep me logged in for 30 days", response.data)

    def test_login_page_sets_a_random_httponly_device_cookie(self):
        response = self.client.get("/auth/login")
        cookies = response.headers.getlist("Set-Cookie")
        device_cookie = next(
            (value for value in cookies if value.startswith("helpdesk_device_id=")),
            "",
        )
        self.assertIn("HttpOnly", device_cookie)
        self.assertIn("SameSite=Lax", device_cookie)
        self.assertIn("Path=/", device_cookie)

    def test_login_ignores_forged_forwarded_for_without_proxyfix(self):
        page = self.client.get("/auth/login")
        self.client.post(
            "/auth/login",
            data={
                "csrf_token": csrf_token_from(page),
                "username": "unknown-user",
                "password": "wrong",
            },
            headers={"X-Forwarded-For": "198.51.100.99"},
        )
        rows = fetch_all(
            "SELECT ip_address, device_hash FROM login_attempts WHERE username = ?",
            ("unknown-user",),
            self.db_path,
        )
        self.assertEqual(rows[0]["ip_address"], "127.0.0.1")
        self.assertRegex(rows[0]["device_hash"], r"^[a-f0-9]{64}$")

    def test_ticket_message_poll_returns_only_new_messages_to_ticket_owner(self):
        student_id = execute_write(
            "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
            ("student", "student@example.edu", "hash", "student"),
            self.db_path,
        )
        ticket_id = create_ticket(
            self.db_path, student_id, "WiFi issue", "IT", "Room network is down"
        )
        first_id = add_ticket_comment(
            self.db_path, ticket_id, student_id, "Initial message"
        )
        second_id = add_ticket_comment(
            self.db_path, ticket_id, student_id, "New reply"
        )
        with self.client.session_transaction() as session:
            session["user_id"] = student_id
            session["username"] = "student"
            session["role"] = "student"

        response = self.client.get(
            f"/tickets/{ticket_id}/messages?after_id={first_id}"
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual([row["id"] for row in response.json["comments"]], [second_id])
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_ticket_message_poll_denies_another_student(self):
        owner_id = execute_write(
            "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
            ("owner", "owner@example.edu", "hash", "student"),
            self.db_path,
        )
        other_id = execute_write(
            "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
            ("other", "other@example.edu", "hash", "student"),
            self.db_path,
        )
        ticket_id = create_ticket(
            self.db_path, owner_id, "WiFi issue", "IT", "Room network is down"
        )
        with self.client.session_transaction() as session:
            session["user_id"] = other_id
            session["username"] = "other"
            session["role"] = "student"

        response = self.client.get(f"/tickets/{ticket_id}/messages")

        self.assertEqual(response.status_code, 403)

    def test_student_ticket_views_refresh_status_without_exposing_internal_notes(self):
        student_id = execute_write(
            "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
            ("owner", "owner@example.edu", "hash", "student"),
            self.db_path,
        )
        admin_id = execute_write(
            "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
            ("technician", "technician@example.edu", "hash", "admin"),
            self.db_path,
        )
        ticket_id = create_ticket(self.db_path, student_id, "Network issue", "IT", "No WiFi")
        create_ticket(self.db_path, admin_id, "Unrelated ticket", "IT", "Not the student's")
        with self.client.session_transaction() as session:
            session["user_id"] = student_id
        admin = self.app.test_client()
        with admin.session_transaction() as session:
            session["user_id"] = admin_id
        detail = f"/tickets/{ticket_id}"
        csrf = csrf_token_from(admin.get(detail))

        response = admin.post(detail, data={
            "csrf_token": csrf,
            "action": "update",
            "status": "In-Progress",
            "priority": "High",
            "category": "IT",
            "internal_notes": "Private technician note",
        })
        self.assertEqual(response.status_code, 302)

        state = self.client.get(detail + "/messages").json["ticket_state"]
        self.assertEqual(set(state), {"status", "priority", "category", "history"})
        self.assertEqual(state["status"], "In-Progress")
        self.assertEqual(state["priority"], "High")
        self.assertEqual(state["history"][-1]["new_status"], "In-Progress")
        for path in ("/dashboard/?live=1", "/tickets/?status=In-Progress&live=1"):
            fragment = self.client.get(path)
            self.assertEqual(fragment.status_code, 200)
            self.assertEqual(fragment.headers["Cache-Control"], "no-store")
            self.assertIn(b"data-student-ticket-live", fragment.data)
            self.assertIn(b"In-Progress", fragment.data)
            self.assertNotIn(b"Unrelated ticket", fragment.data)
            self.assertNotIn(b"Private technician note", fragment.data)
            self.assertNotIn(b"<!doctype", fragment.data.lower())
        old_filter = self.client.get("/tickets/?status=Submitted&live=1")
        self.assertIn(b"No tickets match these filters", old_filter.data)

    def test_login_accepts_email_identifier(self):
        if find_spec("bcrypt") is None:
            self.skipTest("bcrypt is not installed")

        from app.auth.service import create_user

        create_user(
            db_path=self.db_path,
            username="student1",
            email="student1@tarc.edu.my",
            password="Password123!",
            role="student",
            bcrypt_rounds=4,
        )
        page = self.client.get("/auth/login")

        response = self.client.post(
            "/auth/login",
            data={
                "csrf_token": csrf_token_from(page),
                "username": "student1@tarc.edu.my",
                "password": "Password123!",
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/dashboard/")
        rows = fetch_all(
            "SELECT last_login FROM users WHERE email = ?",
            ("student1@tarc.edu.my",),
            self.db_path,
        )
        self.assertTrue(rows[0]["last_login"])

    def test_bruteforce_event_is_logged_when_failure_threshold_is_reached(self):
        execute_write(
            "UPDATE security_settings SET setting_value = ? WHERE setting_key = ?",
            ("1", "login_failure_limit"),
            self.db_path,
        )
        page = self.client.get("/auth/login")
        response = self.client.post(
            "/auth/login",
            data={
                "csrf_token": csrf_token_from(page),
                "username": "unknown-user",
                "password": "incorrect",
            },
        )

        rows = fetch_all(
            "SELECT event_type, payload FROM security_logs WHERE event_type = ?",
            ("BRUTE_FORCE",),
            self.db_path,
        )
        self.assertEqual(response.status_code, 429)
        self.assertEqual(len(rows), 1)
        self.assertIn("Blocked login attempt", rows[0]["payload"])

        retry_page = self.client.get("/auth/login")
        retry = self.client.post(
            "/auth/login",
            data={
                "csrf_token": csrf_token_from(retry_page),
                "username": "unknown-user",
                "password": "incorrect",
            },
        )
        self.assertEqual(retry.status_code, 429)

    def test_local_registration_displays_and_accepts_email_code(self):
        admin_id = execute_write(
            "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
            ("admin", "admin@example.edu", "hash", "admin"),
            self.db_path,
        )
        with self.client.session_transaction() as session:
            session["user_id"] = admin_id
            session["username"] = "admin"
            session["role"] = "admin"

        page = self.client.get("/auth/register")
        response = self.client.post(
            "/auth/register",
            data={
                "csrf_token": csrf_token_from(page),
                "username": "localdemo",
                "email": "localdemo@student.tarc.edu.my",
                "password": "Password123!",
                "confirm_password": "Password123!",
            },
            follow_redirects=True,
        )

        self.assertEqual(response.status_code, 200)
        code_match = re.search(rb"Local demo code.*?(\d{6})", response.data, re.S)
        self.assertIsNotNone(code_match)
        code = code_match.group(1).decode("ascii")
        verify_page = self.client.get("/auth/verify-email")
        verified = self.client.post(
            "/auth/verify-email",
            data={
                "csrf_token": csrf_token_from(verify_page),
                "email": "localdemo@student.tarc.edu.my",
                "code": code,
            },
        )
        users = fetch_all(
            "SELECT email_verified FROM users WHERE lower(email) = ?",
            ("localdemo@student.tarc.edu.my",),
            self.db_path,
        )

        self.assertEqual(verified.status_code, 302)
        self.assertEqual(verified.headers["Location"], "/auth/admin/users")
        self.assertEqual(users[0]["email_verified"], 1)
        audit = fetch_all(
            "SELECT action, target_id FROM audit_logs WHERE actor_user_id = ?",
            (admin_id,),
            self.db_path,
        )
        self.assertEqual(audit[0]["action"], "user.create")

    def test_registration_page_is_available_to_students_and_visitors(self):
        anonymous = self.client.get("/auth/register")
        self.assertEqual(anonymous.status_code, 200)
        self.assertIn(b"Create your account", anonymous.data)

        response = self.client.post(
            "/auth/register",
            data={
                "csrf_token": csrf_token_from(anonymous),
                "username": "selfregistered",
                "email": "selfregistered@student.tarc.edu.my",
                "password": "Password123!",
                "confirm_password": "Password123!",
            },
            follow_redirects=True,
        )
        code_match = re.search(rb"Development verification code: (\d{6})", response.data)
        self.assertEqual(response.status_code, 200)
        self.assertIsNotNone(code_match)
        verify_page = self.client.get("/auth/verify-email")
        verified = self.client.post(
            "/auth/verify-email",
            data={
                "csrf_token": csrf_token_from(verify_page),
                "code": code_match.group(1).decode("ascii"),
            },
        )
        self.assertEqual(verified.status_code, 302)
        self.assertEqual(verified.headers["Location"], "/auth/login")
        rows = fetch_all(
            "SELECT role, email_verified FROM users WHERE username = ?",
            ("selfregistered",),
            self.db_path,
        )
        self.assertEqual(rows, [{"role": "student", "email_verified": 1}])

    def test_public_registration_denies_external_domains_before_mail_or_db_write(self):
        from unittest.mock import patch
        token = csrf_token_from(self.client.get("/auth/register"))
        with patch("app.auth.routes.send_email") as mail:
            for address in ("name@gmail.com", "name@tarumt.edu.my", "name@other.tarc.edu.my",
                            "name@tarc.edu.my.example", "name@other@tarc.edu.my", "@tarc.edu.my"):
                with self.subTest(email=address):
                    result = self.client.post("/auth/register", data={
                        "csrf_token": token, "username": "candidate", "email": address,
                        "password": "Password123!", "confirm_password": "Password123!"})
                    self.assertEqual(result.status_code, 400)
                    self.assertIn(b"@student.tarc.edu.my or @tarc.edu.my", result.data)
            mail.assert_not_called()
        self.assertEqual(fetch_all("SELECT id FROM pending_user_registrations", (), self.db_path), [])
        self.assertEqual(fetch_all("SELECT id FROM users", (), self.db_path), [])

    def test_staff_domain_normalized_and_legacy_pending_code_not_redeemable(self):
        from app.auth.service import verify_pending_user_registration
        result = self.client.post("/auth/register", data={
            "csrf_token": csrf_token_from(self.client.get("/auth/register")),
            "username": "candidate", "email": " Candidate@TARC.EDU.MY ",
            "password": "Password123!", "confirm_password": "Password123!"})
        self.assertEqual(result.status_code, 302)
        with self.client.session_transaction() as session:
            code = session["development_registration_code"]
        self.assertEqual(fetch_all("SELECT email FROM pending_user_registrations", (), self.db_path),
                         [{"email": "candidate@tarc.edu.my"}])
        execute_write("UPDATE pending_user_registrations SET email = ? WHERE email = ?",
                      ("candidate@tarumt.edu.my", "candidate@tarc.edu.my"), self.db_path)
        self.assertFalse(verify_pending_user_registration(self.db_path, "candidate@tarumt.edu.my", code,
                                                         self.app.config["SECRET_KEY"]))
        self.assertEqual(fetch_all("SELECT id FROM users", (), self.db_path), [])

    def test_admin_cannot_provision_external_mailbox(self):
        admin = execute_write("INSERT INTO users (username,email,password_hash,role) VALUES (?,?,?,?)",
                              ("operator", "legacy@example.edu", "hash", "admin"), self.db_path)
        with self.client.session_transaction() as session:
            session["user_id"] = admin
        page = self.client.get("/auth/admin/users/new")
        result = self.client.post("/auth/admin/users/new", data={
            "csrf_token": csrf_token_from(page), "username": "second-admin", "role": "admin",
            "email": "new@example.edu", "password": "Password123!"})
        self.assertEqual(result.status_code, 400)
        self.assertEqual(fetch_all("SELECT id FROM users WHERE email = ?", ("new@example.edu",), self.db_path), [])

    def test_login_page_and_register_page_use_report_ticket_categories(self):
        from app.tickets.service import ALLOWED_CATEGORIES

        with self.client.session_transaction() as session:
            session["user_id"] = execute_write(
                "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
                ("student2", "student2@example.edu", "hash", "student"),
                self.db_path,
            )
            session["username"] = "student2"
            session["role"] = "student"

        page = self.client.get("/tickets/new")
        for category in ALLOWED_CATEGORIES:
            self.assertIn(category.encode(), page.data)
        self.assertNotIn(b"AV Equipment", page.data)

    def test_local_login_requires_and_accepts_email_mfa_code(self):
        from app.auth.service import create_user

        self.app.config["LOGIN_MFA_ENABLED"] = True
        user_id = create_user(
            db_path=self.db_path,
            username="mfauser",
            email="mfauser@student.tarc.edu.my",
            password="Password123!",
            bcrypt_rounds=4,
        )
        page = self.client.get("/auth/login")
        response = self.client.post(
            "/auth/login",
            data={
                "csrf_token": csrf_token_from(page),
                "username": "mfauser@student.tarc.edu.my",
                "password": "Password123!",
            },
            follow_redirects=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Two-step sign-in", response.data)
        code_match = re.search(rb"Local demo code.*?(\d{6})", response.data, re.S)
        self.assertIsNotNone(code_match)
        verify_page = self.client.get("/auth/verify-login-mfa")
        verified = self.client.post(
            "/auth/verify-login-mfa",
            data={
                "csrf_token": csrf_token_from(verify_page),
                "code": code_match.group(1).decode("ascii"),
            },
        )

        self.assertEqual(verified.status_code, 302)
        with self.client.session_transaction() as session:
            self.assertEqual(session.get("user_id"), user_id)
            self.assertNotIn("pending_login_challenge", session)
        last_login = fetch_all(
            "SELECT last_login FROM users WHERE id = ?",
            (user_id,),
            self.db_path,
        )[0]["last_login"]
        self.assertTrue(last_login)

    def test_post_without_csrf_token_is_rejected(self):
        response = self.client.post(
            "/auth/login",
            data={"username": "admin", "password": "Password123!"},
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Bad Request", response.data)

    def test_security_middleware_logs_attack_before_csrf_rejection(self):
        response = self.client.post(
            "/auth/login",
            data={"username": "' OR 1=1 --", "password": "anything"},
        )

        rows = fetch_all(
            "SELECT event_type, payload FROM security_logs",
            (),
            self.db_path,
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(rows[0]["event_type"], "SQLI")

    def test_admin_create_user_page_requires_admin(self):
        response = self.client.get("/auth/admin/users/new")

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/auth/login")

    def test_flash_messages_are_dismissible_bootstrap_alerts(self):
        admin_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("admin", "admin@example.edu", "hash", "admin"),
            self.db_path,
        )
        with self.client.session_transaction() as session:
            session["role"] = "admin"
            session["user_id"] = admin_id
            session["username"] = "admin"
            session["csrf_token"] = "known-token"

        response = self.client.post(
            f"/auth/admin/users/{admin_id}/active",
            data={"csrf_token": "known-token", "is_active": "0"},
            follow_redirects=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"alert alert-dismissible fade show", response.data)
        self.assertIn(b'data-bs-dismiss="alert"', response.data)

    def test_forgot_password_page_and_post_are_available(self):
        page = self.client.get("/auth/forgot-password")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Password Recovery", page.data)
        self.assertIn(b"Registered Email Address", page.data)
        self.assertIn(b"student IDs cannot receive reset email", page.data)

        token = csrf_token_from(page)
        response = self.client.post(
            "/auth/forgot-password",
            data={"csrf_token": token, "email": "student@example.edu"},
            follow_redirects=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"password reset instructions", response.data)

    def test_forgot_password_does_not_accept_username_as_email(self):
        execute_write(
            "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
            ("student1", "student1@example.edu", "hash", "student"),
            self.db_path,
        )
        page = self.client.get("/auth/forgot-password")
        response = self.client.post(
            "/auth/forgot-password",
            data={"csrf_token": csrf_token_from(page), "email": "student1"},
        )
        tokens = fetch_all("SELECT id FROM password_reset_tokens", (), self.db_path)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(tokens, [])

    def test_profile_page_requires_login_and_renders_for_user(self):
        response = self.client.get("/auth/profile")
        self.assertEqual(response.status_code, 302)

        user_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("student1", "student1@example.edu", "hash", "student"),
            self.db_path,
        )
        with self.client.session_transaction() as session:
            session["role"] = "student"
            session["user_id"] = user_id
            session["username"] = "student1"

        response = self.client.get("/auth/profile")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'href="/auth/profile"', response.data)
        self.assertIn(b"student1", response.data)
        self.assertIn(b"Change Password", response.data)
        self.assertNotIn(b">Profile</a>", response.data)
        self.assertNotIn(b'name="email"', response.data)
        self.assertIn(b'name="full_name"', response.data)

    def test_profile_post_updates_own_name_and_password_but_not_email(self):
        if find_spec("bcrypt") is None:
            self.skipTest("bcrypt is not installed")

        user_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role, full_name)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("student1", "student1@example.edu", "old-hash", "student", "Original Name"),
            self.db_path,
        )
        with self.client.session_transaction() as session:
            session["role"] = "student"
            session["user_id"] = user_id
            session["username"] = "student1"

        page = self.client.get("/auth/profile")
        response = self.client.post(
            "/auth/profile",
            data={
                "csrf_token": csrf_token_from(page),
                "email": "changed@example.edu",
                "full_name": "Changed Name",
                "new_password": "NewPassword123!",
                "confirm_password": "NewPassword123!",
            },
            follow_redirects=False,
        )

        rows = fetch_all(
            "SELECT email, full_name, password_hash FROM users WHERE id = ?",
            (user_id,),
            self.db_path,
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(rows[0]["email"], "student1@example.edu")
        self.assertEqual(rows[0]["full_name"], "Changed Name")
        self.assertTrue(rows[0]["password_hash"].startswith("$2"))

    def test_admin_users_list_requires_admin(self):
        response = self.client.get("/auth/admin/users")

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/auth/login")

    def test_admin_users_list_renders_user_rows(self):
        admin_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("admin", "admin@example.edu", "hash", "admin"),
            self.db_path,
        )
        execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("student1", "student1@example.edu", "hash", "student"),
            self.db_path,
        )
        with self.client.session_transaction() as session:
            session["role"] = "admin"
            session["user_id"] = admin_id
            session["username"] = "admin"

        response = self.client.get("/auth/admin/users?search=student&role=student")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"User Management", response.data)
        self.assertIn(b"student1", response.data)
        self.assertNotIn(b"admin@example.edu", response.data)
        self.assertIn(b"Register Student", response.data)

    def test_security_dashboard_contains_settings_and_acknowledge_action(self):
        admin_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("admin", "admin@example.edu", "hash", "admin"),
            self.db_path,
        )
        execute_write(
            """
            INSERT INTO security_logs (source_ip, user_agent, payload, event_type)
            VALUES (?, ?, ?, ?)
            """,
            ("10.0.0.1", "UA", "payload", "SQLI"),
            self.db_path,
        )
        with self.client.session_transaction() as session:
            session["role"] = "admin"
            session["user_id"] = admin_id
            session["username"] = "admin"

        response = self.client.get("/dashboard/security")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Save Security Settings", response.data)
        self.assertIn(b"Acknowledge", response.data)

    def test_admin_create_user_redirects_to_user_list(self):
        admin_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("admin", "admin@example.edu", "hash", "admin"),
            self.db_path,
        )
        with self.client.session_transaction() as session:
            session["role"] = "admin"
            session["user_id"] = admin_id
            session["username"] = "admin"

        page = self.client.get("/auth/admin/users/new")
        token = csrf_token_from(page)
        response = self.client.post(
            "/auth/admin/users/new",
            data={
                "csrf_token": token,
                "username": "createduser",
                "email": "createduser@tarc.edu.my",
                "password": "Password123!",
                "role": "admin",
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/auth/admin/users")
        audit = fetch_all(
            "SELECT action, target_type FROM audit_logs WHERE actor_user_id = ?",
            (admin_id,),
            self.db_path,
        )
        self.assertEqual(audit[-1]["action"], "user.create")
        self.assertEqual(audit[-1]["target_type"], "user")

    def test_admin_direct_provisioning_cannot_bypass_student_email_verification(self):
        admin_id = execute_write(
            "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
            ("admin", "admin@example.edu", "hash", "admin"),
            self.db_path,
        )
        with self.client.session_transaction() as session:
            session["user_id"] = admin_id
            session["username"] = "admin"
            session["role"] = "admin"

        page = self.client.get("/auth/admin/users/new")
        response = self.client.post(
            "/auth/admin/users/new",
            data={
                "csrf_token": csrf_token_from(page),
                "username": "unverifiedstudent",
                "email": "unverified@student.tarc.edu.my",
                "password": "Password123!",
                "role": "student",
            },
        )
        users = fetch_all(
            "SELECT id FROM users WHERE username = ?",
            ("unverifiedstudent",),
            self.db_path,
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(users, [])

    def test_admin_can_reset_user_password(self):
        if find_spec("bcrypt") is None:
            self.skipTest("bcrypt is not installed")

        admin_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("admin", "admin@example.edu", "hash", "admin"),
            self.db_path,
        )
        user_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("student1", "student1@example.edu", "old-hash", "student"),
            self.db_path,
        )
        with self.client.session_transaction() as session:
            session["role"] = "admin"
            session["user_id"] = admin_id
            session["username"] = "admin"

        page = self.client.get("/auth/admin/users")
        token = csrf_token_from(page)
        response = self.client.post(
            f"/auth/admin/users/{user_id}/reset-password",
            data={"csrf_token": token, "password": "NewPassword123!"},
        )

        rows = fetch_all(
            "SELECT password_hash FROM users WHERE id = ?",
            (user_id,),
            self.db_path,
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(rows[0]["password_hash"].startswith("$2"))

    def test_not_found_uses_error_template(self):
        response = self.client.get("/missing-page")

        self.assertEqual(response.status_code, 404)
        self.assertIn(b"Not Found", response.data)

    def test_authorized_attachment_download_requires_ticket_owner(self):
        upload_dir = Path(self.temp_dir.name) / "uploads"
        upload_dir.mkdir(parents=True, exist_ok=True)
        (upload_dir / "proof.png").write_bytes(b"\x89PNG\r\n\x1a\n")
        owner_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("student1", "student1@example.edu", "hash", "student"),
            self.db_path,
        )
        other_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("student2", "student2@example.edu", "hash", "student"),
            self.db_path,
        )
        execute_write(
            """
            INSERT INTO tickets (user_id, title, category, description, image_path)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                owner_id,
                "Projector",
                "Hardware",
                "Broken projector",
                "/tickets/attachments/proof.png",
            ),
            self.db_path,
        )

        with self.client.session_transaction() as session:
            session["user_id"] = other_id
            session["username"] = "student2"
            session["role"] = "student"

        forbidden = self.client.get("/tickets/attachments/proof.png")
        self.assertEqual(forbidden.status_code, 403)
        self.assertIn(b"Forbidden", forbidden.data)

        with self.client.session_transaction() as session:
            session["user_id"] = owner_id
            session["username"] = "student1"
            session["role"] = "student"

        allowed = self.client.get("/tickets/attachments/proof.png")
        self.assertEqual(allowed.status_code, 200)
        allowed.close()
