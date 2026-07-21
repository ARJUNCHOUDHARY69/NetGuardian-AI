import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / '.env')

class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'netguardian_default_dev_key_sec_9981')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # DB URI - SQLite default, PostgreSQL compatible
    db_url = os.getenv('DATABASE_URL', f"sqlite:///{BASE_DIR / 'instance' / 'netguardian.db'}")
    if db_url.startswith("postgres://"):
        db_url = db_url.replace("postgres://", "postgresql://", 1)
    SQLALCHEMY_DATABASE_URI = db_url
    
    REPORTS_DIR = BASE_DIR / os.getenv('REPORTS_DIR', 'reports_output')
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16MB max payload
    DEEPSEEK_API_KEY = os.getenv('DEEPSEEK_API_KEY', '')

class DevelopmentConfig(Config):
    DEBUG = True

class TestingConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    WTF_CSRF_ENABLED = False

class ProductionConfig(Config):
    DEBUG = False

config_by_name = {
    'development': DevelopmentConfig,
    'testing': TestingConfig,
    'production': ProductionConfig,
    'default': DevelopmentConfig
}
