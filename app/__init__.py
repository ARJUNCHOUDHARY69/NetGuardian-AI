import os
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from app.config import config_by_name

db = SQLAlchemy()
login_manager = LoginManager()
login_manager.login_view = 'auth.login'
login_manager.login_message_category = 'warning'

def create_app(config_name=None):
    if config_name is None:
        config_name = os.getenv('FLASK_ENV', 'development')

    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_by_name.get(config_name, config_by_name['default']))

    # Ensure instance and reports output directories exist
    os.makedirs(app.instance_path, exist_ok=True)
    os.makedirs(app.config['REPORTS_DIR'], exist_ok=True)

    db.init_app(app)
    login_manager.init_app(app)

    # Register Flask Blueprints
    from app.routes.auth import auth_bp
    from app.routes.main import main_bp
    from app.routes.scanner import scanner_bp
    from app.routes.report import report_bp
    from app.routes.api import api_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(scanner_bp)
    app.register_blueprint(report_bp)
    app.register_blueprint(api_bp)

    @login_manager.user_loader
    def load_user(user_id):
        from app.models.user import User
        return User.query.get(int(user_id))

    return app
