import os
import unittest
from unittest.mock import patch

from seed_db import seed


class SeedDbTestCase(unittest.TestCase):
    def test_seed_is_blocked_in_production(self):
        with patch.dict(os.environ, {"APP_ENV": "production"}, clear=True):
            with self.assertRaises(RuntimeError):
                seed()
