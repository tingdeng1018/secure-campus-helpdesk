"""Operator-only first administrator creation; no default credentials."""
import argparse
import getpass
import re
import sys
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.models import get_db_connection
from app.auth.email_policy import registration_email


def bootstrap_admin(db_path, username, email, password):
    import bcrypt
    username, email = username.strip(), registration_email(email)
    if not re.fullmatch(r'[A-Za-z0-9_-]{3,64}', username):
        raise ValueError('Username must contain 3-64 letters, digits, underscores or hyphens')
    if not (12 <= len(password) and len(password.encode()) <= 72
            and all(re.search(pattern, password) for pattern in [r'[a-z]', r'[A-Z]', r'[0-9]', r'[^A-Za-z0-9]'])):
        raise ValueError('Use at least 12 characters with upper/lowercase, digits and symbols; maximum 72 UTF-8 bytes')
    digest = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
    with closing(get_db_connection(db_path)) as connection:
        try:
            connection.execute('BEGIN IMMEDIATE')
            if connection.execute('SELECT COUNT(*) FROM users WHERE role = ?', ('admin',)).fetchone()[0]:
                raise ValueError('An administrator already exists; use authenticated user management')
            cursor = connection.execute(
                'INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)',
                (username, email, digest, 'admin'))
            connection.execute(
                'INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, details) VALUES (?, ?, ?, ?, ?)',
                (cursor.lastrowid, 'BOOTSTRAP_ADMIN', 'user', cursor.lastrowid,
                 'First administrator provisioned by local operator; email ownership requires operator verification'))
            connection.commit()
            return cursor.lastrowid
        except Exception:
            connection.rollback()
            raise


if __name__ == '__main__':
    from app import create_app
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--username', required=True)
    parser.add_argument('--email', required=True)
    args = parser.parse_args()
    password = getpass.getpass('New administrator password: ')
    if password != getpass.getpass('Confirm password: '):
        raise SystemExit('Passwords do not match')
    app = create_app()
    identifier = bootstrap_admin(app.config['DATABASE_PATH'], args.username, args.email, password)
    print(f'Created first administrator {identifier}. Verify email ownership before handover.')
