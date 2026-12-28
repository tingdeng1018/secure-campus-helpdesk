import tempfile
import unittest
from pathlib import Path

from app.models import fetch_all, init_db
from app.security.log_queue import SecurityLogWriter
from app.security.middleware import log_security_event


class SecurityLogQueueTestCase(unittest.TestCase):
    def test_queued_security_event_is_batch_written_and_flushable(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "secure_helpdesk.db"
            init_db(db_path)
            writer = SecurityLogWriter(db_path, batch_size=10)

            for index in range(20):
                log_security_event(
                    db_path,
                    "127.0.0.1",
                    "QueueTest",
                    f"routine event {index}",
                    "SUSPICIOUS_INPUT",
                    "/health",
                    "GET",
                    writer=writer,
                )

            self.assertTrue(writer.flush(timeout=2))
            rows = fetch_all(
                "SELECT source_ip, payload, event_type FROM security_logs",
                (),
                db_path,
            )
            self.assertEqual(len(rows), 20)
            self.assertTrue(all(row["source_ip"] == "127.0.0.1" for row in rows))
            self.assertEqual({row["event_type"] for row in rows}, {"SUSPICIOUS_INPUT"})
