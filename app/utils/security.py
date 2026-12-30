"""Security utilities: CSRF protection, safe redirects, headers, rate limiting, escaping."""

from __future__ import annotations

import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse
from xml.sax.saxutils import escape as xml_escape

from flask import current_app, request, session, abort, jsonify


def generate_csrf_token() -> str:
    """Returns the session's CSRF token, creating one if absent."""
    token = session.get('_csrf_token')
    if not token or not isinstance(token, str):
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


def validate_csrf_token() -> None:
    """Validates CSRF token on state-changing requests unless disabled in tests."""
    if not current_app.config.get('WTF_CSRF_ENABLED', True):
        return
    if request.method not in ('POST', 'PUT', 'PATCH', 'DELETE'):
        return

    expected = session.get('_csrf_token', '')
    submitted = (
        request.headers.get('X-CSRF-Token')
        or request.headers.get('X-CSRFToken')
        or request.form.get('csrf_token')
    )
    if not submitted and request.is_json:
        payload = request.get_json(silent=True) or {}
        if isinstance(payload, dict):
            submitted = payload.get('csrf_token')

    if not expected or not submitted or not hmac.compare_digest(str(expected), str(submitted)):
        if request.path.startswith('/api/') or request.accept_mimetypes.best == 'application/json':
            abort(403, description='Invalid or missing CSRF token.')
        abort(403, description='Session security token missing or expired. Please refresh and try again.')


def is_safe_redirect_url(target: str | None) -> bool:
    """Prevents open redirect attacks by permitting only relative same-host paths."""
    if not target or not isinstance(target, str):
        return False
    target = target.strip()
    if target.startswith('//') or '\\' in target:
        return False
    parsed = urlparse(target)
    return not parsed.scheme and not parsed.netloc and target.startswith('/')


def safe_resolve_report_path(base_dir: Path | str, filepath: str) -> Path | None:
    """Ensures a report file path resolves strictly inside REPORTS_DIR."""
    try:
        base_resolved = Path(base_dir).resolve()
        target_resolved = Path(filepath).resolve()
        if not target_resolved.is_relative_to(base_resolved):
            return None
        if not target_resolved.is_file():
            return None
        return target_resolved
    except Exception:
        return None


def safe_xml(value: object) -> str:
    """Escapes untrusted network banners/hostnames for safe ReportLab Paragraph markup."""
    if value is None:
        return ''
    cleaned = ''.join(ch if ch >= ' ' or ch in ('\n', '\t') else ' ' for ch in str(value))
    return xml_escape(cleaned, {'"': '&quot;', "'": '&#39;'})


def apply_security_headers(response):
    """Applies defensive HTTP security headers to every response."""
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault('Permissions-Policy', 'geolocation=(), microphone=(), camera=()')
    response.headers.setdefault(
        'Content-Security-Policy',
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' data: https://fonts.gstatic.com; "
        "img-src 'self' data: blob:; "
        "connect-src 'self'; "
        "frame-ancestors 'self';"
    )
    if request.path.startswith('/api/') and 'text/event-stream' not in response.mimetype:
        response.headers.setdefault('Cache-Control', 'no-store')
    return response


class SlidingWindowRateLimiter:
    """Lightweight in-memory sliding-window rate limiter for auth & API routes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, max_requests: int, window_seconds: int) -> bool:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            dq = self._buckets[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= max_requests:
                return False
            dq.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter()


def check_rate_limit(bucket: str, max_requests: int = 30, window_seconds: int = 60):
    """Returns a 429 JSON response when exceeded, else None."""
    if current_app.config.get('TESTING'):
        return None
    client_ip = request.remote_addr or 'local'
    key = f'{bucket}:{client_ip}'
    if not rate_limiter.allow(key, max_requests, window_seconds):
        return jsonify({'error': 'Rate limit exceeded. Please wait before retrying.'}), 429
    return None
