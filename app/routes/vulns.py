from flask import Blueprint, render_template, request
from flask_login import current_user, login_required

from app.models.device import Device
from app.models.finding import Finding
from app.models.scan import Scan
from app.services.cve_intel import CVEIntelService
from app.services.remediation_engine import build_router_checklist

vulns_bp = Blueprint('vulns', __name__, url_prefix='/vulnerabilities')


@vulns_bp.route('/')
@login_required
def index():
    uid = current_user.id
    sev_filter = request.args.get('severity', '').strip()
    status_filter = request.args.get('status', '').strip()
    kev_only = request.args.get('kev') == '1'

    latest_scan = (
        Scan.query.filter_by(user_id=uid, status='Completed')
        .order_by(Scan.started_at.desc())
        .first()
    )

    findings = []
    if latest_scan:
        q = Finding.query.join(Device).filter(Device.scan_id == latest_scan.id)
        if sev_filter in ('Critical', 'High', 'Medium', 'Low'):
            q = q.filter(Finding.severity == sev_filter)
        if status_filter in ('Open', 'In Progress', 'Remediated', 'Accepted Risk'):
            q = q.filter(Finding.status == status_filter)
        if kev_only:
            q = q.filter(Finding.is_kev.is_(True))
        findings = q.order_by(Finding.is_kev.desc(), Finding.priority_score.desc()).all()

    all_latest = (
        Finding.query.join(Device).filter(Device.scan_id == latest_scan.id).all()
        if latest_scan else []
    )
    stats = {
        'total': len(all_latest),
        'open': sum(1 for f in all_latest if f.status in ('Open', 'In Progress')),
        'remediated': sum(1 for f in all_latest if f.status == 'Remediated'),
        'kev': sum(1 for f in all_latest if f.is_kev),
        'critical': sum(1 for f in all_latest if f.severity == 'Critical'),
    }

    catalog = CVEIntelService.get_catalog()
    playbooks = build_router_checklist()

    return render_template(
        'vulns/index.html',
        latest_scan=latest_scan,
        findings=findings,
        stats=stats,
        catalog=catalog,
        playbooks=playbooks,
        sev_filter=sev_filter,
        status_filter=status_filter,
        kev_only=kev_only,
    )
