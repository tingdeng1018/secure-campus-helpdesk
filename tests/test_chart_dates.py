import tempfile
import unittest
from pathlib import Path

from app import create_app
from app.config import TestingConfig
from app.auth.service import create_user
from app.dashboard.service import get_security_event_counts, security_date_range
from app.models import execute_write


class ChartDateTestCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        class Config(TestingConfig):
            DATABASE_PATH = Path(self.directory.name) / 'test.sqlite3'
            UPLOAD_FOLDER = Path(self.directory.name) / 'uploads'
        self.app = create_app(Config)
        self.db = Config.DATABASE_PATH
        self.client = self.app.test_client()
        self.admin = create_user(self.db, 'chart-admin', 'chart@tarc.edu.my',
                                 'Password123!', 'admin', bcrypt_rounds=4)
        with self.client.session_transaction() as session:
            session['user_id'] = self.admin

    def tearDown(self):
        self.directory.cleanup()

    def test_default_is_thirty_days(self):
        start, end = security_date_range()
        self.assertEqual((end - start).days, 29)

    def test_invalid_ranges_are_rejected(self):
        for start, end in [('abc', None), ('2026-02-30', None),
                           ('2026-02-02', '2026-02-01'),
                           ('2020-01-01', '2026-01-01'),
                           ('9999-12-31', '9999-12-31')]:
            with self.subTest(start=start, end=end), self.assertRaises(ValueError):
                security_date_range(start, end)

    def test_selected_day_includes_entire_day_only(self):
        for timestamp in ['2026-01-01 23:59:59', '2026-01-02 00:00:00',
                          '2026-01-02 23:59:59', '2026-01-03 00:00:00']:
            execute_write('INSERT INTO security_logs (timestamp, source_ip, user_agent, payload, event_type) VALUES (?, ?, ?, ?, ?)',
                          (timestamp, '127.0.0.1', 'test', 'example', 'XSS'), self.db)
        rows = get_security_event_counts(self.db, '2026-01-02', '2026-01-02')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['event_count'], 2)

    def test_api_and_page_validate_dates(self):
        for path in ['/dashboard/api/security-events', '/dashboard/security']:
            self.assertEqual(self.client.get(path + '?from=bad').status_code, 400)
        response = self.client.get('/dashboard/api/security-events?from=2026-01-01&to=2026-01-02')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json, [])

    def test_page_passes_dates_to_chart_and_keeps_admin_guard(self):
        response = self.client.get('/dashboard/security?from=2026-01-01&to=2026-01-02')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Chart start date', response.data)
        self.assertIn(b'from=2026-01-01', response.data)
        with self.client.session_transaction() as session:
            session.clear()
        self.assertEqual(self.client.get('/dashboard/api/security-events').status_code, 403)

    def test_type_filtered_chart_and_global_unacknowledged_count(self):
        for event, ack in [('XSS', 1), ('SQLI', 0), ('SQLI', 0)]:
            execute_write('INSERT INTO security_logs (timestamp,source_ip,user_agent,payload,event_type,is_acknowledged) VALUES (?,?,?,?,?,?)',
                          ('2026-01-02', '127.0.0.1', 'test', 'fixture', event, ack), self.db)
        query = '?from=2026-01-01&to=2026-01-02&event_type=XSS'
        page = self.client.get('/dashboard/security' + query)
        self.assertIn(b'Unacknowledged alerts (all time): <strong>2</strong>', page.data)
        self.assertIn(b'event_type=XSS', page.data.split(b'data-events-url="')[1].split(b'"')[0])
        self.assertEqual(self.client.get('/dashboard/api/security-events' + query).json,
                         [{'event_date': '2026-01-02', 'event_type': 'XSS', 'event_count': 1}])
