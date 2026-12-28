import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.local_rehearsal import find_openssl, generate_certificate


class LocalCertificateTestCase(unittest.TestCase):
    def setUp(self):
        try:
            self.executable = find_openssl()
        except RuntimeError:
            self.skipTest('OpenSSL executable is required for the optional local TLS rehearsal')

    def test_generated_certificate_validates_names_and_rotation_preserves_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            info = generate_certificate(path, self.executable)
            previous = (path / 'localhost.crt').read_bytes()
            self.assertIn('OpenSSL', info['generator'])
            self.assertEqual(json.loads((path / 'certificate-info.json').read_text()), info)
            generate_certificate(path, self.executable)
            self.assertNotEqual(previous, (path / 'localhost.crt').read_bytes())
            backup = list((path / 'certificate-backups').glob('*/localhost.crt'))
            self.assertEqual(len(backup), 1)
            self.assertEqual(backup[0].read_bytes(), previous)

    def test_failed_generation_preserves_current_pair(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            generate_certificate(path, self.executable)
            before = [(path / name).read_bytes() for name in ['localhost.key', 'localhost.crt']]
            with patch('tools.local_rehearsal.subprocess.run', side_effect=subprocess.CalledProcessError(1, 'openssl')):
                with self.assertRaises(subprocess.CalledProcessError):
                    generate_certificate(path, self.executable)
            after = [(path / name).read_bytes() for name in ['localhost.key', 'localhost.crt']]
            self.assertEqual(before, after)
