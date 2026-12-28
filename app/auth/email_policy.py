"""Mailbox admission policy for new accounts, not a filter on existing logins."""
import re


REGISTRATION_EMAIL_HINT = "Use an address ending in @student.tarc.edu.my or @tarc.edu.my."
_DOMAINS = {"student.tarc.edu.my", "tarc.edu.my"}


def registration_email(value):
    address = value.strip().lower()
    local, _, domain = address.partition("@")
    if (not address.isascii() or domain not in _DOMAINS or len(address) > 254
            or len(local) > 64 or not re.fullmatch(r"[a-z0-9_+%-]+(?:\.[a-z0-9_+%-]+)*", local)):
        raise ValueError(REGISTRATION_EMAIL_HINT)
    return address
