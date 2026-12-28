import io
import re
import tempfile
import unittest
from importlib.util import find_spec
from pathlib import Path

from app import create_app
from app.auth.service import create_user
from app.models import fetch_all


def make_png_bytes():
    from PIL import Image

    buffer = io.BytesIO()
    Image.new("RGB", (2, 2), color=(0, 0, 255)).save(buffer, format="PNG")
    buffer.seek(0)
    return buffer


@unittest.skipIf(find_spec("flask") is None, "Flask is not installed")
@unittest.skipIf(find_spec("bcrypt") is None, "bcrypt is not installed")
@unittest.skipIf(find_spec("PIL") is None, "Pillow is not installed")
class E2ESmokeTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "secure_helpdesk.db"

        class TestConfig:
            SECRET_KEY = "test-secret"
            DATABASE_PATH = self.db_path
            UPLOAD_FOLDER = Path(self.temp_dir.name) / "uploads"
            MAX_CONTENT_LENGTH = 5 * 1024 * 1024
            BCRYPT_LOG_ROUNDS = 4
            LOGIN_FAILURE_LIMIT = 5
            LOGIN_LOCK_MINUTES = 15
            TESTING = True
            SESSION_COOKIE_SECURE = False
            SESSION_COOKIE_HTTPONLY = True
            SESSION_COOKIE_SAMESITE = "Lax"
            TRUST_PROXY_HEADERS = False

        self.app = create_app(TestConfig)
        self.client = self.app.test_client()
        with self.app.app_context():
            self.student_id = create_user(
                self.db_path,
                "student",
                "student@tarc.edu.my",
                "Password123!",
                "student",
                bcrypt_rounds=4,
            )
            self.admin_id = create_user(
                self.db_path,
                "admin",
                "admin@tarc.edu.my",
                "Password123!",
                "admin",
                bcrypt_rounds=4,
            )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_helpdesk_e2e_smoke_flow(self):
        self._login("student", "Password123!")
        create_response = self.client.post(
            "/tickets/new",
            data={
                "csrf_token": self._csrf_from_page("/tickets/new"),
                "title": "E2E projector issue",
                "category": "IT",
                "description": "The projector does not display.",
                "image": (make_png_bytes(), "proof.png"),
            },
            content_type="multipart/form-data",
            follow_redirects=False,
        )
        self.assertEqual(create_response.status_code, 302)

        ticket = fetch_all(
            "SELECT id, image_path FROM tickets WHERE title = ?",
            ("E2E projector issue",),
            self.db_path,
        )[0]
        self.assertTrue(ticket["image_path"].startswith("/tickets/attachments/"))
        self.assertFalse(ticket["image_path"].startswith("/static/uploads/"))

        owner_attachment = self.client.get(ticket["image_path"])
        self.assertEqual(owner_attachment.status_code, 200)
        owner_attachment.close()

        self._login("admin", "Password123!")
        update_response = self.client.post(
            f"/tickets/{ticket['id']}",
            data={
                "csrf_token": self._csrf_from_page(f"/tickets/{ticket['id']}"),
                "status": "In-Progress",
                "priority": "High",
                "internal_notes": "Assigned to support.",
            },
            follow_redirects=False,
        )
        self.assertEqual(update_response.status_code, 302)
        updated = fetch_all(
            "SELECT status, priority FROM tickets WHERE id = ?",
            (ticket["id"],),
            self.db_path,
        )[0]
        self.assertEqual(updated["status"], "In-Progress")
        self.assertEqual(updated["priority"], "High")

        missing = self.client.get("/missing-e2e-page")
        self.assertEqual(missing.status_code, 404)
        self.assertIn(b"Not Found", missing.data)

        with self.client.session_transaction() as session:
            session["user_id"] = self.student_id
            session["username"] = "student"
            session["role"] = "student"
        forbidden = self.client.post(
            f"/tickets/{ticket['id']}",
            data={
                "csrf_token": self._csrf_from_page(f"/tickets/{ticket['id']}"),
                "status": "Closed",
                "priority": "Low",
                "internal_notes": "Unauthorized",
            },
        )
        self.assertEqual(forbidden.status_code, 403)
        self.assertIn(b"Forbidden", forbidden.data)

    def _login(self, username, password):
        response = self.client.post(
            "/auth/login",
            data={
                "csrf_token": self._csrf_from_page("/auth/login"),
                "username": username,
                "password": password,
            },
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302)

    def _csrf_from_page(self, path):
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200)
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode("utf-8")
