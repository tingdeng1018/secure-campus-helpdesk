import tempfile
import unittest
from pathlib import Path

from app.models import init_db, fetch_all
from tools.bootstrap_admin import bootstrap_admin


class ReleaseReadinessTestCase(unittest.TestCase):
    def test_first_admin_is_hashed_audited_and_cannot_be_repeated(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / 'bootstrap.sqlite3'
            init_db(db)
            user = bootstrap_admin(db, 'first-admin', 'admin@tarc.edu.my', 'StrongPassword123!')
            rows = fetch_all('SELECT password_hash FROM users WHERE id = ?', (user,), db)
            self.assertTrue(rows[0]['password_hash'].startswith('$2b$12$'))
            self.assertEqual(len(fetch_all('SELECT id FROM audit_logs WHERE action = ?', ('BOOTSTRAP_ADMIN',), db)), 1)
            with self.assertRaises(ValueError):
                bootstrap_admin(db, 'another-admin', 'other@tarc.edu.my', 'StrongPassword123!')
            self.assertEqual(len(fetch_all('SELECT id FROM users', (), db)), 1)

    def test_bootstrap_rejects_invalid_input(self):
        with self.assertRaisesRegex(ValueError, "student.tarc.edu.my"):
            bootstrap_admin(None, 'campus-admin', 'operator@gmail.com', 'StrongPassword123!')
        for name, email, password in [('ab', 'a@tarc.edu.my', 'StrongPassword123!'),
                                      ('admin', 'invalid', 'StrongPassword123!'),
                                      ('admin', 'a@tarc.edu.my', 'weak')]:
            with self.subTest(name=name, email=email), self.assertRaises(ValueError):
                bootstrap_admin(None, name, email, password)

    def test_templates_have_no_runtime_cdn_or_inline_blocks(self):
        import re
        root = Path(__file__).resolve().parents[1] / 'app' / 'templates'
        for path in root.rglob('*.html'):
            content = path.read_text(encoding='utf-8')
            with self.subTest(path=str(path)):
                self.assertNotRegex(content, r'<style\b')
                self.assertNotRegex(content, r'<script\s*>')
                self.assertNotRegex(content, r'(?:src|href)=["\x27]https?://')
