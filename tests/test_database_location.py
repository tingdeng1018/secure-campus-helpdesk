import tempfile
import unittest
from pathlib import Path
from app import create_app

class DatabaseLocationTests(unittest.TestCase):
    def test_non_test_app_rejects_alternate_database_before_opening_it(self):
        with tempfile.TemporaryDirectory() as td:
            alternate=Path(td)/'unexpected.sqlite3'
            class Config:
                SECRET_KEY='test-only'
                TESTING=False
                DATABASE_PATH=alternate
            with self.assertRaisesRegex(RuntimeError,'canonical project database'):
                create_app(Config)
            self.assertFalse(alternate.exists())

    def test_testing_app_may_use_isolated_database(self):
        with tempfile.TemporaryDirectory() as td:
            class Config:
                SECRET_KEY='test-only'
                TESTING=True
                SECURITY_LOG_ASYNC=False
                DATABASE_PATH=Path(td)/'test.sqlite3'
                UPLOAD_FOLDER=Path(td)/'uploads'
            app=create_app(Config)
            self.assertEqual(app.config['DATABASE_PATH'],Config.DATABASE_PATH)

if __name__=='__main__':unittest.main()
