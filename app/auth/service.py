import hashlib
import hmac
import secrets
from contextlib import closing
from datetime import datetime, timedelta, timezone

from app.auth.email_policy import registration_email
from app.models import execute_write, fetch_all, get_db_connection


GENERIC_LOGIN_ERROR = "用户名或密码错误"
LOCKED_LOGIN_ERROR = "登录尝试过多，请稍后再试"
ALLOWED_ROLES = ("student", "admin")


def utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0, tzinfo=None)


def check_password_hash(password, password_hash):
    import bcrypt

    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))


def create_user(
    db_path,
    username,
    email,
    password,
    role="student",
    bcrypt_rounds=12,
    actor_user_id=None,
):
    if role not in ALLOWED_ROLES:
        raise ValueError("Invalid role")
    email = registration_email(email)

    import bcrypt

    password_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt(rounds=bcrypt_rounds),
    ).decode("utf-8")

    user_id = execute_write(
        """
        INSERT INTO users (username, email, password_hash, role)
        VALUES (?, ?, ?, ?)
        """,
        (username.strip(), email, password_hash, role),
        db_path,
    )
    if actor_user_id is not None:
        _record_user_creation_audit(db_path, actor_user_id, user_id, role)
    return user_id


def create_pending_user_registration(
    db_path,
    username,
    email,
    password,
    bcrypt_rounds=12,
    expires_minutes=10,
    now=None,
    verification_secret=None,
):
    import bcrypt

    normalized_email = registration_email(email)
    current_time = now or utc_now()
    expires_at = (current_time + timedelta(minutes=expires_minutes)).isoformat(
        timespec="seconds"
    )
    password_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt(rounds=bcrypt_rounds),
    ).decode("utf-8")
    code = f"{secrets.randbelow(1_000_000):06d}"
    if not verification_secret:
        raise ValueError("Email verification is not configured")
    code_hash = _hash_verification_code(code, verification_secret)
    normalized_username = username.strip()

    if fetch_all(
        "SELECT id FROM users WHERE lower(email) = ? OR lower(username) = lower(?)",
        (normalized_email, normalized_username),
        db_path,
    ):
        raise ValueError("An account with this username or email already exists")

    recent = fetch_all(
        "SELECT created_at FROM pending_user_registrations WHERE lower(email) = ?",
        (normalized_email,),
        db_path,
    )
    if recent and current_time - datetime.fromisoformat(recent[0]["created_at"]) < timedelta(seconds=60):
        raise ValueError("Please wait before requesting another verification code")

    execute_write(
        "DELETE FROM pending_user_registrations WHERE expires_at <= ? OR lower(email) = ? OR lower(username) = lower(?)",
        (current_time.isoformat(timespec="seconds"), normalized_email, normalized_username),
        db_path,
    )
    execute_write(
        """
        INSERT INTO pending_user_registrations (
            username, email, password_hash, verification_code_hash, expires_at
        ) VALUES (?, ?, ?, ?, ?)
        """,
        (normalized_username, normalized_email, password_hash, code_hash, expires_at),
        db_path,
    )
    return code


def verify_pending_user_registration(
    db_path, email, code, verification_secret=None, now=None, actor_user_id=None
):
    if not verification_secret:
        raise ValueError("Email verification is not configured")
    current_time = now or utc_now()
    # A pending code issued before the domain policy changed must not create an account.
    try:
        normalized_email = registration_email(email)
    except ValueError:
        return False
    rows = fetch_all(
        """
        SELECT id, username, email, password_hash, verification_code_hash,
               expires_at, attempts
        FROM pending_user_registrations
        WHERE lower(email) = ?
        """,
        (normalized_email,),
        db_path,
    )
    if not rows:
        return False

    pending = rows[0]
    if pending["attempts"] >= 5 or datetime.fromisoformat(pending["expires_at"]) <= current_time:
        delete_pending_user_registration(db_path, normalized_email)
        return False

    supplied_hash = _hash_verification_code(code.strip(), verification_secret)
    if not secrets.compare_digest(supplied_hash, pending["verification_code_hash"]):
        execute_write(
            "UPDATE pending_user_registrations SET attempts = attempts + 1 WHERE id = ?",
            (pending["id"],),
            db_path,
        )
        return False

    user_id = execute_write(
        """
        INSERT INTO users (username, email, password_hash, role, email_verified)
        VALUES (?, ?, ?, 'student', 1)
        """,
        (pending["username"], pending["email"], pending["password_hash"]),
        db_path,
    )
    if actor_user_id is not None:
        _record_user_creation_audit(db_path, actor_user_id, user_id, "student")
    delete_pending_user_registration(db_path, normalized_email)
    return True


def _record_user_creation_audit(db_path, actor_user_id, user_id, role):
    execute_write(
        """
        INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, details)
        VALUES (?, ?, ?, ?, ?)
        """,
        (actor_user_id, "user.create", "user", user_id, f"role={role}"),
        db_path,
    )


def delete_pending_user_registration(db_path, email):
    execute_write(
        "DELETE FROM pending_user_registrations WHERE lower(email) = ?",
        (email.strip().lower(),),
        db_path,
    )


def _hash_verification_code(code, secret):
    return hmac.new(
        str(secret).encode("utf-8"),
        code.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def create_login_mfa_challenge(
    db_path,
    user_id,
    verification_secret,
    expires_minutes=5,
    cooldown_seconds=60,
    now=None,
):
    current_time = now or utc_now()
    current_iso = current_time.isoformat(timespec="seconds")
    if not fetch_all(
        "SELECT id FROM users WHERE id = ? AND is_active = 1 AND email_verified = 1",
        (user_id,),
        db_path,
    ):
        raise ValueError("User is not eligible for MFA")

    active = fetch_all(
        """
        SELECT created_at FROM login_mfa_challenges
        WHERE user_id = ? AND expires_at > ?
        ORDER BY id DESC LIMIT 1
        """,
        (user_id, current_iso),
        db_path,
    )
    if active and current_time - datetime.fromisoformat(active[0]["created_at"]) < timedelta(
        seconds=cooldown_seconds
    ):
        raise ValueError("A login code was sent recently. Check your email or wait before retrying.")

    execute_write(
        "DELETE FROM login_mfa_challenges WHERE user_id = ? OR expires_at <= ?",
        (user_id, current_iso),
        db_path,
    )
    challenge_token = secrets.token_urlsafe(32)
    code = f"{secrets.randbelow(1_000_000):06d}"
    challenge_hash = hashlib.sha256(challenge_token.encode("utf-8")).hexdigest()
    code_hash = _hash_verification_code(code, verification_secret)
    expires_at = (current_time + timedelta(minutes=expires_minutes)).isoformat(
        timespec="seconds"
    )
    execute_write(
        """
        INSERT INTO login_mfa_challenges (
            user_id, challenge_token_hash, verification_code_hash, expires_at
        ) VALUES (?, ?, ?, ?)
        """,
        (user_id, challenge_hash, code_hash, expires_at),
        db_path,
    )
    return challenge_token, code


def verify_login_mfa_challenge(db_path, challenge_token, code, verification_secret):
    current_time = utc_now()
    challenge_hash = hashlib.sha256(challenge_token.encode("utf-8")).hexdigest()
    rows = fetch_all(
        """
        SELECT id, user_id, verification_code_hash, expires_at, attempts
        FROM login_mfa_challenges
        WHERE challenge_token_hash = ?
        """,
        (challenge_hash,),
        db_path,
    )
    if not rows:
        return None

    challenge = rows[0]
    if challenge["attempts"] >= 5 or datetime.fromisoformat(challenge["expires_at"]) <= current_time:
        delete_login_mfa_challenge(db_path, challenge["id"])
        return None

    supplied_hash = _hash_verification_code(code.strip(), verification_secret)
    if not secrets.compare_digest(supplied_hash, challenge["verification_code_hash"]):
        execute_write(
            "UPDATE login_mfa_challenges SET attempts = attempts + 1 WHERE id = ?",
            (challenge["id"],),
            db_path,
        )
        return None

    users = fetch_all(
        "SELECT id, username, email, role FROM users WHERE id = ? AND is_active = 1 AND email_verified = 1",
        (challenge["user_id"],),
        db_path,
    )
    delete_login_mfa_challenge(db_path, challenge["id"])
    return users[0] if users else None


def delete_login_mfa_challenge(db_path, challenge_id):
    execute_write(
        "DELETE FROM login_mfa_challenges WHERE id = ?",
        (challenge_id,),
        db_path,
    )


def get_login_mfa_challenge_id(db_path, challenge_token):
    token_hash = hashlib.sha256(challenge_token.encode("utf-8")).hexdigest()
    rows = fetch_all(
        "SELECT id FROM login_mfa_challenges WHERE challenge_token_hash = ?",
        (token_hash,),
        db_path,
    )
    return rows[0]["id"] if rows else None


def list_users(db_path, search="", role=""):
    search_term = f"%{search.strip()}%"
    parameters = []
    where_clauses = []

    if search.strip():
        where_clauses.append("(users.username LIKE ? OR users.email LIKE ?)")
        parameters.extend([search_term, search_term])

    if role in ALLOWED_ROLES:
        where_clauses.append("users.role = ?")
        parameters.append(role)

    where_sql = ""
    if where_clauses:
        where_sql = "WHERE " + " AND ".join(where_clauses)

    return fetch_all(
        f"""
        SELECT
            users.id,
            users.username,
            users.email,
            users.role,
            users.is_active,
            users.created_at,
            users.last_login,
            COUNT(tickets.id) AS ticket_count
        FROM users
        LEFT JOIN tickets ON tickets.user_id = users.id
        {where_sql}
        GROUP BY users.id
        ORDER BY users.created_at DESC, users.id DESC
        """,
        tuple(parameters),
        db_path,
    )


def set_user_active(db_path, user_id, is_active, actor_user_id=None):
    result = execute_write(
        """
        UPDATE users
        SET is_active = ?,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        (1 if is_active else 0, user_id),
        db_path,
    )
    if actor_user_id is not None:
        execute_write(
            """
            INSERT INTO audit_logs (
                actor_user_id,
                action,
                target_type,
                target_id,
                details
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                actor_user_id,
                "user.enable" if is_active else "user.disable",
                "user",
                user_id,
                f"is_active={1 if is_active else 0}",
            ),
            db_path,
        )
    return result


def reset_user_password(
    db_path,
    user_id,
    new_password,
    bcrypt_rounds=12,
    actor_user_id=None,
):
    import bcrypt

    password_hash = bcrypt.hashpw(
        new_password.encode("utf-8"),
        bcrypt.gensalt(rounds=bcrypt_rounds),
    ).decode("utf-8")

    result = execute_write(
        """
        UPDATE users
        SET password_hash = ?,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        (password_hash, user_id),
        db_path,
    )
    if actor_user_id is not None:
        execute_write(
            """
            INSERT INTO audit_logs (
                actor_user_id,
                action,
                target_type,
                target_id,
                details
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (actor_user_id, "user.password_reset", "user", user_id, "password_hash_updated=1"),
            db_path,
        )
    return result


def update_user_profile(
    db_path,
    user_id,
    full_name,
    email,
    new_password="",
    bcrypt_rounds=12,
):
    normalized_email = email.strip().lower()
    if new_password:
        import bcrypt

        password_hash = bcrypt.hashpw(
            new_password.encode("utf-8"),
            bcrypt.gensalt(rounds=bcrypt_rounds),
        ).decode("utf-8")
        return execute_write(
            """
            UPDATE users
            SET full_name = ?,
                email = ?,
                password_hash = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (full_name.strip(), normalized_email, password_hash, user_id),
            db_path,
        )

    return execute_write(
        """
        UPDATE users
        SET full_name = ?,
            email = ?,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        (full_name.strip(), normalized_email, user_id),
        db_path,
    )


def create_password_reset_token(db_path, account_identifier, now=None, expires_minutes=30):
    identifier = account_identifier.strip().lower()
    if "@" not in identifier:
        return None
    rows = fetch_all(
        """
        SELECT id
        FROM users
        WHERE lower(email) = ? AND is_active = 1
        """,
        (identifier,),
        db_path,
    )
    if not rows:
        return None

    token = secrets.token_urlsafe(32)
    token_hash = _hash_reset_token(token)
    current_time = now or utc_now()
    expires_at = (current_time + timedelta(minutes=expires_minutes)).isoformat(
        timespec="seconds"
    )
    execute_write(
        """
        INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
        VALUES (?, ?, ?)
        """,
        (rows[0]["id"], token_hash, expires_at),
        db_path,
    )
    return token


def reset_password_with_token(db_path, token, new_password, bcrypt_rounds=12, now=None):
    token_hash = _hash_reset_token(token)
    current_time = now or utc_now()
    rows = fetch_all(
        """
        SELECT password_reset_tokens.id, user_id, expires_at, used_at
        FROM password_reset_tokens
        JOIN users ON users.id = password_reset_tokens.user_id
        WHERE token_hash = ? AND users.is_active = 1
        """,
        (token_hash,),
        db_path,
    )
    if not rows:
        return False

    reset = rows[0]
    if reset["used_at"] or datetime.fromisoformat(reset["expires_at"]) <= current_time:
        return False

    import bcrypt
    password_hash = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt(rounds=bcrypt_rounds)).decode()
    # Hash outside SQLite's writer lock; recheck expiry, account state and use inside it.
    with closing(get_db_connection(db_path)) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        stamp = (now or utc_now()).isoformat(timespec="seconds")
        claimed = connection.execute(
            """UPDATE password_reset_tokens SET used_at = ?
               WHERE id = ? AND used_at IS NULL AND expires_at > ?
               AND EXISTS (SELECT 1 FROM users WHERE id = password_reset_tokens.user_id AND is_active = 1)""",
            (stamp, reset["id"], stamp))
        if claimed.rowcount != 1:
            return False
        connection.execute("UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                           (password_hash, reset["user_id"]))
        return True


def _hash_reset_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def authenticate_user(
    db_path,
    username,
    password,
    ip_address,
    password_checker=check_password_hash,
    failure_limit=5,
    lock_minutes=15,
    window_minutes=15,
    now=None,
    device_hash=None,
):
    current_time = now or utc_now()
    users = fetch_all(
        """
        SELECT id, username, email, password_hash, role, is_active
        FROM users
        WHERE (username = ? OR lower(email) = lower(?))
            AND is_active = 1
            AND email_verified = 1
        """,
        (username, username),
        db_path,
    )

    user = users[0] if users else None
    account_key = (user["username"] if user else username).strip().casefold()
    if is_ip_blocked(db_path, ip_address, account_key, now=current_time):
        return {
            "authenticated": False,
            "blocked": True,
            "message": LOCKED_LOGIN_ERROR,
            "user": None,
        }

    password_valid = bool(
        user and _password_matches(password_checker, password, user["password_hash"])
    )

    if not password_valid:
        lock_triggered = record_failed_login(
            db_path=db_path,
            ip_address=ip_address,
            failure_limit=failure_limit,
            lock_minutes=lock_minutes,
            window_minutes=window_minutes,
            now=current_time,
            username=account_key,
            device_hash=device_hash,
        )
        return {
            "authenticated": False,
            "blocked": lock_triggered,
            "message": LOCKED_LOGIN_ERROR if lock_triggered else GENERIC_LOGIN_ERROR,
            "user": None,
        }

    reset_login_attempts(
        db_path,
        ip_address,
        now=current_time,
        username=account_key,
        device_hash=device_hash,
    )
    return {
        "authenticated": True,
        "blocked": False,
        "message": "",
        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "role": user["role"],
        },
    }


def record_successful_login(db_path, user_id, now=None):
    timestamp = (now or utc_now()).isoformat(timespec="seconds")
    execute_write(
        "UPDATE users SET last_login = ?, updated_at = ? WHERE id = ?",
        (timestamp, timestamp, user_id),
        db_path,
    )


def is_ip_blocked(db_path, ip_address, username="__legacy_ip_only__", now=None):
    current_time = now or utc_now()
    rows = fetch_all(
        "SELECT blocked_until FROM login_attempts WHERE ip_address = ? AND username = ?",
        (ip_address, username),
        db_path,
    )

    if not rows or not rows[0]["blocked_until"]:
        return False

    blocked_until = datetime.fromisoformat(rows[0]["blocked_until"])
    return blocked_until > current_time


def _password_matches(password_checker, password, password_hash):
    try:
        return password_checker(password, password_hash)
    except (TypeError, ValueError):
        return False


def record_failed_login(
    db_path,
    ip_address,
    failure_limit=5,
    lock_minutes=15,
    window_minutes=15,
    now=None,
    username="__legacy_ip_only__",
    device_hash=None,
):
    current_time = now or utc_now()
    timestamp = current_time.isoformat(timespec="seconds")
    with closing(get_db_connection(db_path)) as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            """
            SELECT failed_count, first_attempt, blocked_until
            FROM login_attempts
            WHERE ip_address = ? AND username = ?
            """,
            (ip_address, username),
        ).fetchone()
        first_attempt = timestamp
        failed_count = 1
        if row:
            previous_first_attempt = row["first_attempt"] or timestamp
            window_expired = current_time - datetime.fromisoformat(
                previous_first_attempt
            ) >= timedelta(minutes=window_minutes)
            lock_expired = bool(
                row["blocked_until"]
                and datetime.fromisoformat(row["blocked_until"]) <= current_time
            )
            if not window_expired and not lock_expired:
                first_attempt = previous_first_attempt
                failed_count = row["failed_count"] + 1

        blocked_until = None
        if failed_count >= failure_limit:
            blocked_until = (current_time + timedelta(minutes=lock_minutes)).isoformat(
                timespec="seconds"
            )

        connection.execute(
            """
            INSERT INTO login_attempts (
                ip_address, username, device_hash, failed_count, first_attempt,
                blocked_until, last_attempt_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ip_address, username) DO UPDATE SET
                device_hash = excluded.device_hash,
                failed_count = excluded.failed_count,
                first_attempt = excluded.first_attempt,
                blocked_until = excluded.blocked_until,
                last_attempt_at = excluded.last_attempt_at,
                updated_at = excluded.updated_at
            """,
            (
                ip_address,
                username,
                device_hash,
                failed_count,
                first_attempt,
                blocked_until,
                timestamp,
                timestamp,
            ),
        )
        connection.commit()
    return blocked_until is not None


def reset_login_attempts(
    db_path, ip_address, now=None, username="__legacy_ip_only__", device_hash=None
):
    current_time = now or utc_now()
    timestamp = current_time.isoformat(timespec="seconds")
    execute_write(
        """
        INSERT INTO login_attempts (
            ip_address, username, device_hash, failed_count, first_attempt,
            blocked_until, last_attempt_at, updated_at
        ) VALUES (?, ?, ?, 0, ?, NULL, ?, ?)
        ON CONFLICT(ip_address, username) DO UPDATE SET
            device_hash = excluded.device_hash,
            failed_count = 0,
            first_attempt = excluded.first_attempt,
            blocked_until = NULL,
            last_attempt_at = excluded.last_attempt_at,
            updated_at = excluded.updated_at
        """,
        (ip_address, username, device_hash, timestamp, timestamp, timestamp),
        db_path,
    )
