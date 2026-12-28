import smtplib
from email.message import EmailMessage


def is_smtp_configured(config):
    return all(
        config.get(key)
        for key in ("SMTP_HOST", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_FROM")
    )


def send_email(config, to_address, subject, body, smtp_factory=None):
    if not is_smtp_configured(config):
        raise RuntimeError("SMTP is not configured")

    smtp_factory = smtp_factory or smtplib.SMTP
    message = EmailMessage()
    message["From"] = config["SMTP_FROM"]
    message["To"] = to_address
    message["Subject"] = subject
    message.set_content(body)

    port = int(config.get("SMTP_PORT", 587))
    timeout = int(config.get("SMTP_TIMEOUT", 10))
    with smtp_factory(config["SMTP_HOST"], port, timeout=timeout) as smtp:
        if _as_bool(config.get("SMTP_USE_TLS", True)):
            smtp.starttls()
        smtp.login(config["SMTP_USERNAME"], config["SMTP_PASSWORD"])
        smtp.send_message(message)


def _as_bool(value):
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}
