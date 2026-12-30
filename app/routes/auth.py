from datetime import datetime, timezone

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user

from app.extensions import db
from app.models.audit_log import AuditLog
from app.models.user import User
from app.utils.security import check_rate_limit, is_safe_redirect_url
from app.utils.validators import validate_email, validate_password, validate_username

auth_bp = Blueprint('auth', __name__, url_prefix='/auth')


@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))

    if request.method == 'POST':
        limited = check_rate_limit('register', max_requests=15, window_seconds=60)
        if limited:
            flash('Too many registration attempts. Please wait a minute.', 'danger')
            return render_template('auth/register.html'), 429

        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip().lower()
        organization = (request.form.get('organization', '') or 'Personal Security Lab').strip()[:120]
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        ok_u, u_val = validate_username(username)
        ok_e, e_val = validate_email(email)
        ok_p, p_msg = validate_password(password)

        if not ok_u:
            flash(u_val, 'danger')
            return render_template('auth/register.html')
        if not ok_e:
            flash(e_val, 'danger')
            return render_template('auth/register.html')
        if password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return render_template('auth/register.html')
        if not ok_p:
            flash(p_msg, 'danger')
            return render_template('auth/register.html')

        existing_user = User.query.filter((User.username == u_val) | (User.email == e_val)).first()
        if existing_user:
            flash('Username or email address is already registered.', 'warning')
            return render_template('auth/register.html')

        user = User(username=u_val, email=e_val, organization=organization, role='auditor')
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        db.session.add(AuditLog(user_id=user.id, action='REGISTER', target=user.username, ip_address=request.remote_addr))
        db.session.commit()

        flash('Registration successful! Please sign in to access NetGuardian AI v2.0.', 'success')
        return redirect(url_for('auth.login'))

    return render_template('auth/register.html')


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    from flask import current_app
    if current_app.config.get('AUTO_LOGIN_LOCAL', True) or current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))

    if request.method == 'POST':
        limited = check_rate_limit('login', max_requests=20, window_seconds=60)
        if limited:
            flash('Too many login attempts. Please wait a minute.', 'danger')
            return render_template('auth/login.html'), 429

        identifier = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        remember = bool(request.form.get('remember'))

        user = User.query.filter(
            (User.username == identifier) | (User.email == identifier.lower())
        ).first()

        if not user or not user.check_password(password):
            flash('Invalid username/email or password.', 'danger')
            return render_template('auth/login.html')

        user.last_login_at = datetime.now(timezone.utc)
        db.session.add(AuditLog(user_id=user.id, action='LOGIN', target=user.username, ip_address=request.remote_addr))
        db.session.commit()

        login_user(user, remember=remember)
        next_page = request.args.get('next')
        if is_safe_redirect_url(next_page):
            return redirect(next_page)
        return redirect(url_for('main.dashboard'))

    return render_template('auth/login.html')


@auth_bp.route('/logout', methods=['POST', 'GET'])
@login_required
def logout():
    db.session.add(AuditLog(user_id=current_user.id, action='LOGOUT', target=current_user.username, ip_address=request.remote_addr))
    db.session.commit()
    logout_user()
    flash('You have been logged out successfully.', 'info')
    return redirect(url_for('auth.login'))


@auth_bp.route('/profile')
@login_required
def profile():
    logs = AuditLog.query.filter_by(user_id=current_user.id).order_by(AuditLog.created_at.desc()).limit(15).all()
    return render_template('auth/profile.html', user=current_user, logs=logs)
