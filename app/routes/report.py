from flask import Blueprint, render_template, send_file, flash, redirect, url_for
from flask_login import login_required, current_user
from app.models.report import Report
from app.models.scan import Scan

report_bp = Blueprint('report', __name__, url_prefix='/report')

@report_bp.route('/')
@login_required
def list_reports():
    reports = Report.query.join(Scan).filter(Scan.user_id == current_user.id).order_by(Report.generated_at.desc()).all()
    return render_template('reports/index.html', reports=reports)

@report_bp.route('/download/<int:report_id>')
@login_required
def download_report(report_id):
    report = Report.query.join(Scan).filter(Report.id == report_id, Scan.user_id == current_user.id).first_or_404()
    return send_file(report.filepath, as_attachment=True, download_name=report.filename)
