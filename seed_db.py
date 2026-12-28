"""
开发环境数据库种子脚本。
运行: py seed_db.py
"""
import os

from app import create_app
from app.auth.service import create_user
from app.models import fetch_all


def seed():
    app_env = (os.environ.get("APP_ENV") or os.environ.get("FLASK_ENV") or "development").lower()
    if app_env not in {"development", "dev", "testing", "test"}:
        raise RuntimeError("seed_db.py is only allowed in development or testing environments")

    app = create_app()
    with app.app_context():
        db_path = app.config["DATABASE_PATH"]
        existing = fetch_all("SELECT username FROM users", (), db_path)
        existing_names = {row["username"] for row in existing}

        accounts = [
            ("admin", "admin@tarc.edu.my", "Password123!", "admin"),
            ("student", "student@tarc.edu.my", "Password123!", "student"),
        ]
        for username, email, password, role in accounts:
            if username not in existing_names:
                create_user(db_path, username, email, password, role)
                print(f"[+] Created {role}: {username}")
            else:
                print(f"[~] Skipped (exists): {username}")


if __name__ == "__main__":
    seed()
