from flask import Blueprint, current_app, flash, redirect, render_template, request, send_file, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.models.audit_log import AuditLog
from app.models.report import Report
from app.models.scan import Scan
from app.models.wifi_snapshot import WifiSnapshot
from app.services.report_service import generate_report_file
from app.utils.security import safe_resolve_report_path

report_bp = Blueprint('report', __name__, url_prefix='/report')


@report_bp.route('/')
@login_required
def list_reports():
    reports = (
        Report.query.join(Scan)
        .filter(Scan.user_id == current_user.id)
        .order_by(Report.generated_at.desc())
        .all()
    )
    scans = (
        Scan.query.filter_by(user_id=current_user.id, status='Completed')
        .order_by(Scan.started_at.desc())
        .all()
    )
    return render_template('reports/index.html', reports=reports, scans=scans)


@report_bp.route('/generate/<int:scan_id>/<string:fmt>', methods=['POST'])
@login_required
def generate(scan_id: int, fmt: str):
    fmt = fmt.lower().strip()
    if fmt not in ('pdf', 'html', 'json', 'csv', 'sarif'):
        flash('Unsupported report format requested.', 'danger')
        return redirect(url_for('report.list_reports'))

    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()
    latest_wifi = WifiSnapshot.query.filter_by(user_id=current_user.id).order_by(WifiSnapshot.created_at.desc()).first()

    meta = generate_report_file(scan, current_app.config['REPORTS_DIR'], fmt, wifi_snapshot=latest_wifi)
    rep = Report(
        scan_id=scan.id,
        filename=meta['filename'],
        filepath=meta['filepath'],
        report_format=fmt,
        sha256_checksum=meta['sha256'],
        file_size_bytes=meta['size'],
    )
    db.session.add(rep)
    db.session.add(AuditLog(user_id=current_user.id, action='GENERATE_REPORT', target=meta['filename'], details=fmt, ip_address=request.remote_addr))
    db.session.commit()

    flash(f'Generated {fmt.upper()} report: {meta["filename"]} (SHA-256 verified).', 'success')
    return redirect(request.referrer or url_for('report.list_reports'))


@report_bp.route('/download/<int:report_id>')
@login_required
def download_report(report_id: int):
    report = (
        Report.query.join(Scan)
        .filter(Report.id == report_id, Scan.user_id == current_user.id)
        .first_or_404()
    )
    safe_path = safe_resolve_report_path(current_app.config['REPORTS_DIR'], report.filepath)
    if not safe_path:
        flash('Report file is missing or failed integrity path check.', 'danger')
        return redirect(url_for('report.list_reports'))
    return send_file(str(safe_path), as_attachment=True, download_name=report.filename)
