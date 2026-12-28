import unittest

from app.email import is_smtp_configured, send_email


class FakeSMTP:
    instances = []

    def __init__(self, host, port, timeout=10):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.started_tls = False
        self.login_args = None
        self.messages = []
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def starttls(self):
        self.started_tls = True

    def login(self, username, password):
        self.login_args = (username, password)

    def send_message(self, message):
        self.messages.append(message)


class EmailServiceTestCase(unittest.TestCase):
    def setUp(self):
        FakeSMTP.instances.clear()

    def test_smtp_configuration_requires_host_username_password_and_sender(self):
        self.assertFalse(is_smtp_configured({}))
        self.assertFalse(
            is_smtp_configured(
                {
                    "SMTP_HOST": "smtp.gmail.com",
                    "SMTP_USERNAME": "fixture-sender@example.com",
                    "SMTP_PASSWORD": "",
                    "SMTP_FROM": "fixture-sender@example.com",
                }
            )
        )
        self.assertTrue(
            is_smtp_configured(
                {
                    "SMTP_HOST": "smtp.gmail.com",
                    "SMTP_USERNAME": "fixture-sender@example.com",
                    "SMTP_PASSWORD": "app-password",
                    "SMTP_FROM": "fixture-sender@example.com",
                }
            )
        )

    def test_send_email_uses_starttls_and_authentication(self):
        config = {
            "SMTP_HOST": "smtp.gmail.com",
            "SMTP_PORT": 587,
            "SMTP_USE_TLS": True,
            "SMTP_USERNAME": "fixture-sender@example.com",
            "SMTP_PASSWORD": "app-password",
            "SMTP_FROM": "fixture-sender@example.com",
        }

        send_email(
            config,
            to_address="student@example.edu",
            subject="Reset password",
            body="Use this link.",
            smtp_factory=FakeSMTP,
        )

        smtp = FakeSMTP.instances[0]
        self.assertEqual((smtp.host, smtp.port), ("smtp.gmail.com", 587))
        self.assertTrue(smtp.started_tls)
        self.assertEqual(smtp.login_args, ("fixture-sender@example.com", "app-password"))
        self.assertEqual(smtp.messages[0]["From"], "fixture-sender@example.com")
        self.assertEqual(smtp.messages[0]["To"], "student@example.edu")
        self.assertEqual(smtp.messages[0]["Subject"], "Reset password")
