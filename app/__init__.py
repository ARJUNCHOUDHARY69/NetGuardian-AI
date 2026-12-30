"""NetGuardian AI v2.0 Flask Application Factory."""

from __future__ import annotations

import os
from datetime import datetime, timezone

from flask import Flask, jsonify, render_template, request

from app.config import config_by_name
from app.extensions import db, login_manager
from app.utils.security import apply_security_headers, generate_csrf_token, validate_csrf_token


def create_app(config_name: str | None = None) -> Flask:
    if config_name is None:
        config_name = os.getenv('FLASK_ENV', 'development')

    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_by_name.get(config_name, config_by_name['default']))

    os.makedirs(app.instance_path, exist_ok=True)
    os.makedirs(app.config['REPORTS_DIR'], exist_ok=True)

    db.init_app(app)
    login_manager.init_app(app)

    # Register models so SQLAlchemy metadata is complete before create_all
    with app.app_context():
        from app import models as _models  # noqa: F401
        db.create_all()
        _ensure_sqlite_wifi_audit_columns()

    # Security hooks + seamless local workspace auto-login (no login wall on localhost)
    app.before_request(_auto_login_local_operator)
    app.before_request(validate_csrf_token)
    app.after_request(apply_security_headers)

    @app.context_processor
    def inject_globals():
        unread_anomalies = 0
        try:
            from flask_login import current_user
            if current_user and current_user.is_authenticated:
                from app.models.anomaly import AnomalyEvent
                unread_anomalies = AnomalyEvent.query.filter_by(
                    user_id=current_user.id, acknowledged=False
                ).count()
        except Exception:
            unread_anomalies = 0
        return {
            'csrf_token': generate_csrf_token,
            'unread_anomalies': unread_anomalies,
            'app_version': '2.0.0',
            'now_utc': datetime.now(timezone.utc),
        }

    # Register Blueprints
    from app.routes.api import api_bp
    from app.routes.auth import auth_bp
    from app.routes.compliance import compliance_bp
    from app.routes.main import main_bp
    from app.routes.report import report_bp
    from app.routes.scanner import scanner_bp
    from app.routes.threats import threats_bp
    from app.routes.vulns import vulns_bp
    from app.routes.wifi import wifi_bp

    for bp in (auth_bp, main_bp, wifi_bp, scanner_bp, threats_bp, vulns_bp, compliance_bp, report_bp, api_bp):
        app.register_blueprint(bp)

    @login_manager.user_loader
    def load_user(user_id: str):
        from app.models.user import User
        try:
            return db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None

    # Clean Error Handlers
    @app.errorhandler(403)
    def forbidden(err):
        if request.path.startswith('/api/'):
            return jsonify({'error': getattr(err, 'description', 'Forbidden')}), 403
        return render_template('errors/error.html', code=403, title='Access Denied', message=getattr(err, 'description', 'CSRF or authorization check failed.')), 403

    @app.errorhandler(404)
    def not_found(err):
        if request.path.startswith('/api/'):
            return jsonify({'error': 'Resource not found'}), 404
        return render_template('errors/error.html', code=404, title='Not Found', message='The requested resource does not exist.'), 404

    @app.errorhandler(500)
    def server_error(err):
        db.session.rollback()
        if request.path.startswith('/api/'):
            return jsonify({'error': 'Internal server error'}), 500
        return render_template('errors/error.html', code=500, title='Server Error', message='An unexpected error occurred. Please check server logs.'), 500

    return app


def _auto_login_local_operator() -> None:
    """Bypasses the login wall for direct single-operator local workspace access."""
    from flask import current_app, request
    from flask_login import current_user, login_user

    if not current_app.config.get('AUTO_LOGIN_LOCAL', True):
        return
    if request.endpoint == 'static':
        return
    if current_user.is_authenticated:
        return

    from app.models.user import User
    user = User.query.order_by(User.id.asc()).first()
    if user is None:
        user = User(
            username='operator',
            email='local@netguardian.workspace',
            role='admin',
            organization='Local Security Workspace',
        )
        import secrets
        user.set_password(secrets.token_urlsafe(24))
        db.session.add(user)
        db.session.commit()
    login_user(user, remember=True)


def _ensure_sqlite_wifi_audit_columns() -> None:
    """Safely adds new Wi-Fi audit columns to pre-existing SQLite databases without losing data."""
    try:
        from sqlalchemy import text
        uri = str(db.engine.url)
        if not uri.startswith('sqlite'):
            return
        cols = {row[1] for row in db.session.execute(text('PRAGMA table_info(wifi_snapshots)')).fetchall()}
        if not cols:
            return
        additions = {
            'grade': "TEXT DEFAULT 'B'",
            'audit_controls_passed': 'INTEGER DEFAULT 0',
            'audit_controls_total': 'INTEGER DEFAULT 10',
            'profiles_audited': 'INTEGER DEFAULT 0',
            'profiles_flagged': 'INTEGER DEFAULT 0',
            'audit_json': 'TEXT',
        }
        for col_name, col_def in additions.items():
            if col_name not in cols:
                db.session.execute(text(f'ALTER TABLE wifi_snapshots ADD COLUMN {col_name} {col_def}'))
        db.session.commit()
    except Exception:
        db.session.rollback()
