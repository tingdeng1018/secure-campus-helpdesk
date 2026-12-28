import tempfile
import unittest
from pathlib import Path

from app.migrations import migrate_static_uploads
from app.models import execute_write, fetch_all, init_db


class MigrationTestCase(unittest.TestCase):
    def test_static_uploads_are_migrated_and_unreferenced_files_quarantined(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            db_path = root / "secure_helpdesk.db"
            static_dir = root / "app" / "static" / "uploads"
            private_dir = root / "instance" / "uploads"
            quarantine_dir = root / "instance" / "quarantine" / "static_uploads"
            static_dir.mkdir(parents=True)
            (static_dir / ".gitkeep").write_text("")
            (static_dir / "old.png").write_bytes(b"old-image")
            (static_dir / "orphan.png").write_bytes(b"orphan-image")
            init_db(db_path)
            user_id = execute_write(
                """
                INSERT INTO users (username, email, password_hash, role)
                VALUES (?, ?, ?, ?)
                """,
                ("student", "student@example.edu", "hash", "student"),
                db_path,
            )
            ticket_id = execute_write(
                """
                INSERT INTO tickets (user_id, title, category, description, image_path)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    "Projector",
                    "Hardware",
                    "Broken projector",
                    "/static/uploads/old.png",
                ),
                db_path,
            )

            result = migrate_static_uploads(db_path, static_dir, private_dir, quarantine_dir)
            rows = fetch_all("SELECT image_path FROM tickets WHERE id = ?", (ticket_id,), db_path)

            self.assertEqual(rows[0]["image_path"], "/tickets/attachments/old.png")
            self.assertTrue((private_dir / "old.png").exists())
            self.assertFalse((static_dir / "old.png").exists())
            self.assertTrue((quarantine_dir / "orphan.png").exists())
            self.assertEqual(len(result["migrated"]), 1)
            self.assertEqual(result["quarantined"], ["orphan.png"])
