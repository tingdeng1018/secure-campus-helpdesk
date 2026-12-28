import html
import ipaddress
import re
import unicodedata
from urllib.parse import unquote

from app.models import execute_write


MALICIOUS_PATTERNS = (
    ("SQLI", re.compile(r"\bunion(?:\s+all)?\s+select\b", re.IGNORECASE)),
    (
        "SQLI",
        re.compile(
            r"\b(?:or|and)\s+(?:1\s*=\s*1|['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?)",
            re.IGNORECASE,
        ),
    ),
    (
        "SQLI",
        re.compile(r";\s*(?:drop|insert|update|delete)\s+(?:table|into|from|set)\b", re.IGNORECASE),
    ),
    ("SQLI", re.compile(r"\b(?:sleep|benchmark)\s*\(", re.IGNORECASE)),
    (
        "SQLI",
        re.compile(r"(?:['\"`]\s*--|/\*|\*/|;\s*--)", re.IGNORECASE),
    ),
    ("XSS", re.compile(r"<\s*script\b", re.IGNORECASE)),
    ("XSS", re.compile(r"\bjavascript\s*:", re.IGNORECASE)),
    ("XSS", re.compile(r"<[^>]{0,1000}\bon[a-z]{3,}\s*=", re.IGNORECASE)),
    ("XSS", re.compile(r"<\s*(?:iframe|object|embed|svg)\b", re.IGNORECASE)),
    ("XSS", re.compile(r"\bsrcdoc\s*=", re.IGNORECASE)),
)
MAX_LOG_PAYLOAD_LENGTH = 500
MAX_LOG_FIELD_LENGTH = 500
SQLI_PARAMETERIZED_FIELDS = {"description", "body", "internal_notes", "reply_body"}
SENSITIVE_ASSIGNMENT_PATTERN = re.compile(
    r"(?is)\b(password|passwd|token|secret|authorization|api[_-]?key)\b[\"']?\s*[:=]\s*.*?(?=\s+\b(?:password|passwd|token|secret|authorization|api[_-]?key)\b[\"']?\s*[:=]|&|$)"
)
BEARER_TOKEN_PATTERN = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")
URL_UNICODE_ESCAPE_PATTERN = re.compile(r"%u([0-9a-f]{4})", re.IGNORECASE)
BACKSLASH_ESCAPE_PATTERN = re.compile(r"\\(?:u([0-9a-f]{4})|x([0-9a-f]{2}))", re.IGNORECASE)
HEX_LITERAL_PATTERN = re.compile(r"(?i)(?<![\w])(?:0x([0-9a-f]{4,})|x'([0-9a-f]{4,})')")
MYSQL_EXECUTABLE_COMMENT_PATTERN = re.compile(r"/\*!\s*\d*\s*(.*?)\*/", re.DOTALL)
SQL_COMMENT_PATTERN = re.compile(r"/\*(?:.|\s)*?\*/", re.DOTALL)
ZERO_WIDTH_CHARACTERS = dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff\u2060"), None)


def detect_malicious_payload(text_values, strict_sqli=True):
    for value in text_values:
        if value is None:
            continue

        if isinstance(value, tuple) and len(value) == 2:
            field_name, raw_value = value
        else:
            field_name, raw_value = "", value
        text = str(raw_value)
        normalized_text = normalize_payload(text)
        for event_type, pattern in MALICIOUS_PATTERNS:
            if event_type == "SQLI" and (
                not strict_sqli or str(field_name).casefold() in SQLI_PARAMETERIZED_FIELDS
            ):
                continue
            if pattern.search(normalized_text):
                return {
                    "event_type": event_type,
                    "payload": text,
                    "matched_pattern": pattern.pattern[:MAX_LOG_FIELD_LENGTH],
                }

    return None


def normalize_payload(text):
    normalized = str(text).translate(ZERO_WIDTH_CHARACTERS).replace("\x00", "")
    normalized = unicodedata.normalize("NFKC", normalized)

    for _ in range(4):
        previous = normalized
        normalized = URL_UNICODE_ESCAPE_PATTERN.sub(
            lambda match: chr(int(match.group(1), 16)), normalized
        )
        normalized = BACKSLASH_ESCAPE_PATTERN.sub(_decode_backslash_escape, normalized)
        normalized = html.unescape(normalized)
        normalized = unquote(normalized, errors="replace")
        normalized = unicodedata.normalize("NFKC", normalized)
        if normalized == previous:
            break

    normalized = MYSQL_EXECUTABLE_COMMENT_PATTERN.sub(r" \1 ", normalized)
    normalized = SQL_COMMENT_PATTERN.sub("", normalized)
    normalized = HEX_LITERAL_PATTERN.sub(_decode_hex_literal, normalized)
    normalized = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+", "", normalized)
    return re.sub(r"\s+", " ", normalized)


def _decode_backslash_escape(match):
    codepoint = match.group(1) or match.group(2)
    return chr(int(codepoint, 16))


def _decode_hex_literal(match):
    encoded = match.group(1) or match.group(2)
    try:
        decoded = bytes.fromhex(encoded).decode("utf-8")
    except (UnicodeDecodeError, ValueError):
        return match.group(0)
    if all(character.isprintable() or character.isspace() for character in decoded):
        return decoded
    return match.group(0)


def log_security_event(
    db_path,
    source_ip,
    user_agent,
    payload,
    event_type,
    request_path,
    request_method,
    matched_pattern=None,
    writer=None,
):
    safe_payload = sanitize_log_payload(payload)
    event = {
        "source_ip": str(source_ip or "unknown")[:64],
        "user_agent": str(user_agent or "")[:MAX_LOG_FIELD_LENGTH],
        "payload": safe_payload,
        "matched_pattern": str(matched_pattern or "")[:MAX_LOG_FIELD_LENGTH] or None,
        "event_type": str(event_type)[:40],
        "request_path": str(request_path or "")[:MAX_LOG_FIELD_LENGTH],
        "request_method": str(request_method or "")[:20],
    }
    if writer is not None:
        writer.enqueue(event)
        return

    execute_write(
        """
        INSERT INTO security_logs (
            source_ip, user_agent, payload, matched_pattern, event_type,
            request_path, request_method
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        tuple(event[field] for field in (
            "source_ip", "user_agent", "payload", "matched_pattern",
            "event_type", "request_path", "request_method"
        )),
        db_path,
    )


def sanitize_log_payload(payload):
    text = "" if payload is None else str(payload)
    text = SENSITIVE_ASSIGNMENT_PATTERN.sub(
        lambda match: f"{match.group(1)}=[REDACTED]", text
    )
    text = BEARER_TOKEN_PATTERN.sub("Bearer [REDACTED]", text)
    if len(text) > MAX_LOG_PAYLOAD_LENGTH:
        return text[: MAX_LOG_PAYLOAD_LENGTH - 13] + "...[truncated]"
    return text


def extract_text_inputs(flask_request):
    values = []
    values.extend(_named_values(flask_request.args.items(multi=True)))
    values.extend(_named_values(flask_request.form.items(multi=True)))

    if flask_request.is_json:
        json_payload = flask_request.get_json(silent=True)
        values.extend(_flatten_json_values(json_payload))

    return values


def _named_values(items):
    return [(str(name), value) for name, value in items if value is not None]


def _flatten_json_values(value, parent_key=""):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _flatten_json_values(item, str(key))
    elif isinstance(value, list):
        for item in value:
            yield from _flatten_json_values(item, parent_key)
    elif value is not None:
        yield (parent_key, value) if parent_key else ("", value)


def _client_ip(flask_request, trust_proxy_headers=False):
    candidate = flask_request.remote_addr or "unknown"
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return "unknown"


def register_security_middleware(app):
    from flask import abort, current_app, request

    @app.before_request
    def security_gateway():
        detection = detect_malicious_payload(extract_text_inputs(request))
        if detection is None:
            return None

        log_security_event(
            db_path=current_app.config["DATABASE_PATH"],
            source_ip=_client_ip(
                request, bool(current_app.config.get("TRUST_PROXY_HEADERS"))
            ),
            user_agent=request.headers.get("User-Agent", ""),
            payload=detection["payload"],
            event_type=detection["event_type"],
            request_path=request.path,
            request_method=request.method,
            matched_pattern=detection["matched_pattern"],
            writer=current_app.extensions.get("security_log_writer"),
        )

        abort(403, description="Forbidden")

    return app
