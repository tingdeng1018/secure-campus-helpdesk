import os
from pathlib import Path

from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parent.parent
INSTANCE_DIR = BASE_DIR / "instance"
load_dotenv(BASE_DIR / ".env", override=False)


class Config:
    ENV_NAME = "base"
    SECRET_KEY = os.environ.get("SECRET_KEY")
    DATABASE_PATH = INSTANCE_DIR / "secure_campus_helpdesk.sqlite3"
    UPLOAD_FOLDER = INSTANCE_DIR / "uploads"
    MAX_CONTENT_LENGTH = 5 * 1024 * 1024
    BCRYPT_LOG_ROUNDS = 12
    LOGIN_FAILURE_LIMIT = 5
    LOGIN_LOCK_MINUTES = 15
    LOGIN_MFA_ENABLED = os.environ.get("LOGIN_MFA_ENABLED", "true").lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    SESSION_COOKIE_SECURE = False
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    TRUST_PROXY_HEADERS = os.environ.get("TRUST_PROXY_HEADERS", "false").lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    TRUSTED_PROXY_HOPS = int(os.environ.get("TRUSTED_PROXY_HOPS", "1"))
    SECURITY_LOG_ASYNC = True
    DEBUG = False
    TESTING = False
    SMTP_HOST = os.environ.get("SMTP_HOST", "")
    SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
    SMTP_USE_TLS = os.environ.get("SMTP_USE_TLS", "true").lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    SMTP_USERNAME = os.environ.get("SMTP_USERNAME", "")
    SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
    SMTP_FROM = os.environ.get("SMTP_FROM", SMTP_USERNAME)
    SMTP_TIMEOUT = int(os.environ.get("SMTP_TIMEOUT", "10"))


class DevelopmentConfig(Config):
    ENV_NAME = "development"
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-change-this-secret")
    DEBUG = True
    SESSION_COOKIE_SECURE = False


class TestingConfig(Config):
    ENV_NAME = "testing"
    SECRET_KEY = os.environ.get("SECRET_KEY", "test-secret")
    TESTING = True
    SESSION_COOKIE_SECURE = False
    SECURITY_LOG_ASYNC = False


class ProductionConfig(Config):
    ENV_NAME = "production"
    LOGIN_MFA_ENABLED = True
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"


CONFIG_BY_ENV = {
    "development": DevelopmentConfig,
    "dev": DevelopmentConfig,
    "testing": TestingConfig,
    "test": TestingConfig,
    "production": ProductionConfig,
    "prod": ProductionConfig,
}


def get_config_class(env_name=None):
    selected = (env_name or os.environ.get("APP_ENV") or os.environ.get("FLASK_ENV") or "development").lower()
    return CONFIG_BY_ENV.get(selected, DevelopmentConfig)
