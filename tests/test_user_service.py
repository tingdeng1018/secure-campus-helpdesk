import tempfile
import unittest
from importlib.util import find_spec
from pathlib import Path

from app.auth.service import (
    create_password_reset_token,
    create_user,
    reset_password_with_token,
    reset_user_password,
    set_user_active,
    update_user_profile,
)
from app.models import execute_write, fetch_all, init_db


class UserServiceTestCase(unittest.TestCase):
    @unittest.skipIf(find_spec("bcrypt") is None, "bcrypt is not installed")
    def test_create_user_hashes_password_with_bcrypt(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)

            user_id = create_user(
                db_path=db_path,
                username="newstudent",
                email="newstudent@tarc.edu.my",
                password="Password123!",
                role="student",
                bcrypt_rounds=12,
            )

            rows = fetch_all(
                "SELECT username, password_hash, role FROM users WHERE id = ?",
                (user_id,),
                db_path,
            )
            self.assertEqual(rows[0]["username"], "newstudent")
            self.assertEqual(rows[0]["role"], "student")
            self.assertTrue(rows[0]["password_hash"].startswith("$2"))
            self.assertNotEqual(rows[0]["password_hash"], "Password123!")

    def test_create_user_rejects_invalid_role(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)

            with self.assertRaises(ValueError):
                create_user(
                    db_path=db_path,
                    username="badrole",
                    email="badrole@example.edu",
                    password="Password123!",
                    role="superuser",
                )

    @unittest.skipIf(find_spec("bcrypt") is None, "bcrypt is not installed")
    def test_update_user_profile_and_password(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)
            user_id = create_user(
                db_path=db_path,
                username="student1",
                email="student1@tarc.edu.my",
                password="Password123!",
                role="student",
                bcrypt_rounds=4,
            )

            update_user_profile(
                db_path=db_path,
                user_id=user_id,
                full_name="Student One",
                email="student.one@tarc.edu.my",
                new_password="NewPassword123!",
                bcrypt_rounds=4,
            )

            rows = fetch_all(
                "SELECT full_name, email, password_hash FROM users WHERE id = ?",
                (user_id,),
                db_path,
            )
            self.assertEqual(rows[0]["full_name"], "Student One")
            self.assertEqual(rows[0]["email"], "student.one@tarc.edu.my")
            self.assertTrue(rows[0]["password_hash"].startswith("$2"))

    @unittest.skipIf(find_spec("bcrypt") is None, "bcrypt is not installed")
    def test_password_reset_token_can_reset_password_once(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)
            user_id = create_user(
                db_path=db_path,
                username="student1",
                email="student1@tarc.edu.my",
                password="Password123!",
                role="student",
                bcrypt_rounds=4,
            )

            token = create_password_reset_token(db_path, "student1@tarc.edu.my")
            self.assertTrue(token)
            self.assertTrue(
                reset_password_with_token(
                    db_path,
                    token,
                    "ResetPassword123!",
                    bcrypt_rounds=4,
                )
            )
            self.assertFalse(
                reset_password_with_token(
                    db_path,
                    token,
                    "AnotherPassword123!",
                    bcrypt_rounds=4,
                )
            )
            rows = fetch_all(
                """
                SELECT used_at FROM password_reset_tokens
                WHERE user_id = ?
                """,
                (user_id,),
                db_path,
            )
            self.assertIsNotNone(rows[0]["used_at"])

    @unittest.skipIf(find_spec("bcrypt") is None, "bcrypt is not installed")
    def test_password_reset_token_requires_email_not_username(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)
            create_user(
                db_path=db_path,
                username="student1",
                email="student1@tarc.edu.my",
                password="Password123!",
                role="student",
                bcrypt_rounds=4,
            )

            self.assertIsNone(create_password_reset_token(db_path, "student1"))
            self.assertTrue(create_password_reset_token(db_path, "student1@tarc.edu.my"))

    def test_admin_user_account_actions_are_audited(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)
            admin_id = fetch_all(
                """
                SELECT id FROM users WHERE id = ?
                """,
                (
                    execute_write(
                        """
                        INSERT INTO users (username, email, password_hash, role)
                        VALUES (?, ?, ?, ?)
                        """,
                        ("admin", "admin@tarc.edu.my", "hash", "admin"),
                        db_path,
                    ),
                ),
                db_path,
            )[0]["id"]
            user_id = execute_write(
                """
                INSERT INTO users (username, email, password_hash, role)
                VALUES (?, ?, ?, ?)
                """,
                ("student1", "student1@tarc.edu.my", "hash", "student"),
                db_path,
            )
            set_user_active(db_path, user_id, False, actor_user_id=admin_id)

            audits = fetch_all(
                """
                SELECT action, target_type, target_id, actor_user_id
                FROM audit_logs
                WHERE target_type = ?
                ORDER BY id ASC
                """,
                ("user",),
                db_path,
            )
            self.assertEqual([row["action"] for row in audits], ["user.disable"])
            self.assertEqual(audits[0]["target_id"], user_id)
            self.assertEqual(audits[0]["actor_user_id"], admin_id)
