"""Environment-driven Flask configuration with hardened defaults."""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / '.env')


def _resolve_secret_key() -> str:
    env_key = os.getenv('SECRET_KEY', '').strip()
    if env_key and env_key != 'netguardian_default_dev_key_sec_9981':
        return env_key
    # Persist a generated secret inside instance/ so sessions survive restarts
    # without committing any static secret to version control.
    instance_dir = BASE_DIR / 'instance'
    instance_dir.mkdir(parents=True, exist_ok=True)
    secret_file = instance_dir / '.secret_key'
    if secret_file.exists():
        stored = secret_file.read_text(encoding='utf-8').strip()
        if len(stored) >= 32:
            return stored
    generated = secrets.token_hex(32)
    try:
        secret_file.write_text(generated, encoding='utf-8')
    except OSError:
        pass
    return generated


class Config:
    SECRET_KEY = _resolve_secret_key()
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    db_url = os.getenv(
        'DATABASE_URL',
        f"sqlite:///{(BASE_DIR / 'instance' / 'netguardian_v2.db').as_posix()}"
    )
    if db_url.startswith('postgres://'):
        db_url = db_url.replace('postgres://', 'postgresql://', 1)
    SQLALCHEMY_DATABASE_URI = db_url

    REPORTS_DIR = BASE_DIR / os.getenv('REPORTS_DIR', 'reports_output')
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB

    # Security cookie settings
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    SESSION_COOKIE_SECURE = os.getenv('SESSION_COOKIE_SECURE', '0') == '1'
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = 'Lax'
    PERMANENT_SESSION_LIFETIME = timedelta(hours=12)
    WTF_CSRF_ENABLED = True
    AUTO_LOGIN_LOCAL = os.getenv('AUTO_LOGIN_LOCAL', '1') == '1'

    # AI Copilot settings (supports DeepSeek or any OpenAI-compatible provider)
    DEEPSEEK_API_KEY = os.getenv('DEEPSEEK_API_KEY', '').strip()
    DEEPSEEK_BASE_URL = os.getenv('DEEPSEEK_BASE_URL', 'https://api.deepseek.com').rstrip('/')
    DEEPSEEK_MODEL = os.getenv('DEEPSEEK_MODEL', 'deepseek-chat').strip()
    OPENAI_API_KEY = os.getenv('OPENAI_API_KEY', '').strip()

    # Optional NVD API key for higher CVE lookup rate limits (free from nist.gov)
    NVD_API_KEY = os.getenv('NVD_API_KEY', '').strip()
    ENABLE_LIVE_CVE_API = os.getenv('ENABLE_LIVE_CVE_API', '1') == '1'

    # Scanner guardrails
    MAX_CONCURRENT_SCANS = int(os.getenv('MAX_CONCURRENT_SCANS', '2'))
    MAX_HOSTS_PER_SCAN = int(os.getenv('MAX_HOSTS_PER_SCAN', '256'))
    ALLOW_PUBLIC_SUBNET_SCANS = os.getenv('ALLOW_PUBLIC_SUBNET_SCANS', '0') == '1'


class DevelopmentConfig(Config):
    DEBUG = True


class TestingConfig(Config):
    TESTING = True
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    WTF_CSRF_ENABLED = False
    AUTO_LOGIN_LOCAL = False
    ENABLE_LIVE_CVE_API = False
    SECRET_KEY = 'testing-ephemeral-secret-key-not-for-prod'


class ProductionConfig(Config):
    DEBUG = False
    SESSION_COOKIE_SECURE = os.getenv('SESSION_COOKIE_SECURE', '1') == '1'


config_by_name = {
    'development': DevelopmentConfig,
    'testing': TestingConfig,
    'production': ProductionConfig,
    'default': DevelopmentConfig,
}
