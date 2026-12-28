import os
import tempfile
import unittest
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from app import create_app
from app.config import ProductionConfig


@unittest.skipIf(find_spec("flask") is None, "Flask is not installed")
class ConfigTestCase(unittest.TestCase):
    def test_production_requires_secret_key_from_environment(self):
        class TestProductionConfig(ProductionConfig):
            TESTING = True
            SECURITY_LOG_ASYNC = False
            DATABASE_PATH = Path(tempfile.gettempdir()) / "secure_helpdesk_config_test.db"

        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                create_app(TestProductionConfig)

    def test_production_session_cookie_is_secure(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            class TestProductionConfig(ProductionConfig):
                TESTING = True
                SECURITY_LOG_ASYNC = False
                DATABASE_PATH = Path(temp_dir) / "secure_helpdesk.db"

            with patch.dict(os.environ, {"SECRET_KEY": "production-secret"}, clear=True):
                app = create_app(TestProductionConfig)

            self.assertTrue(app.config["SESSION_COOKIE_SECURE"])
            self.assertTrue(app.config["SESSION_COOKIE_HTTPONLY"])
            self.assertEqual(app.config["SESSION_COOKIE_SAMESITE"], "Lax")

    def test_production_csp_removes_unsafe_inline(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            class TestProductionConfig(ProductionConfig):
                TESTING = True
                SECURITY_LOG_ASYNC = False
                DATABASE_PATH = Path(temp_dir) / "secure_helpdesk.db"

            with patch.dict(os.environ, {"SECRET_KEY": "production-secret"}, clear=True):
                app = create_app(TestProductionConfig)

            response = app.test_client().get("/auth/login")
            csp = response.headers["Content-Security-Policy"]

            self.assertNotIn("'unsafe-inline'", csp)
            self.assertIn("object-src 'none'", csp)
