import tempfile
import unittest
from pathlib import Path

from app.auth.service import create_user, create_password_reset_token, reset_password_with_token
from app.models import execute_write, fetch_all, init_db


class ResetAccountStateTestCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.db = Path(self.directory.name) / 'test.sqlite3'
        init_db(self.db)
        self.uid = create_user(self.db, 'reset-student', 'reset@tarc.edu.my',
                               'Password123!', bcrypt_rounds=4)

    def tearDown(self):
        self.directory.cleanup()

    def test_disabled_account_cannot_request_reset(self):
        execute_write('UPDATE users SET is_active = ? WHERE id = ?', (0, self.uid), self.db)
        self.assertIsNone(create_password_reset_token(self.db, 'reset@tarc.edu.my'))
        self.assertEqual(fetch_all('SELECT id FROM password_reset_tokens', (), self.db), [])

    def test_disabled_after_issue_cannot_use_token_or_change_hash(self):
        token = create_password_reset_token(self.db, 'reset@tarc.edu.my')
        before = fetch_all('SELECT password_hash FROM users WHERE id = ?', (self.uid,), self.db)[0]
        execute_write('UPDATE users SET is_active = ? WHERE id = ?', (0, self.uid), self.db)
        self.assertFalse(reset_password_with_token(self.db, token, 'ResetPassword123!', bcrypt_rounds=4))
        after = fetch_all('SELECT password_hash FROM users WHERE id = ?', (self.uid,), self.db)[0]
        self.assertEqual(before, after)

    def test_enabled_account_reset_still_works(self):
        token = create_password_reset_token(self.db, 'reset@tarc.edu.my')
        self.assertTrue(reset_password_with_token(self.db, token, 'ResetPassword123!', bcrypt_rounds=4))
        self.assertFalse(reset_password_with_token(self.db, token, 'OtherPassword123!', bcrypt_rounds=4))

    def test_two_concurrent_submissions_only_one_password_wins(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from app.auth.service import check_password_hash
        token = create_password_reset_token(self.db, 'reset@tarc.edu.my')
        gate = Barrier(2)
        def submit(password):
            gate.wait(timeout=5)
            return reset_password_with_token(self.db, token, password, bcrypt_rounds=4)
        passwords = ['NewPasswordOne123!', 'NewPasswordTwo123!']
        with ThreadPoolExecutor(2) as pool:
            outcomes = list(pool.map(submit, passwords))
        self.assertCountEqual(outcomes, [True, False])
        digest = fetch_all('SELECT password_hash FROM users WHERE id = ?', (self.uid,), self.db)[0]['password_hash']
        self.assertEqual([check_password_hash(p, digest) for p in passwords], outcomes)
