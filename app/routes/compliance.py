from flask import Blueprint, render_template
from flask_login import current_user, login_required

from app.models.device import Device
from app.models.finding import Finding
from app.models.scan import Scan
from app.services.risk_engine import aggregate_compliance_posture

compliance_bp = Blueprint('compliance', __name__, url_prefix='/compliance')


@compliance_bp.route('/')
@login_required
def index():
    latest_scan = (
        Scan.query.filter_by(user_id=current_user.id, status='Completed')
        .order_by(Scan.started_at.desc())
        .first()
    )
    findings = (
        Finding.query.join(Device).filter(Device.scan_id == latest_scan.id).all()
        if latest_scan else []
    )
    posture = aggregate_compliance_posture(findings)
    return render_template(
        'compliance/index.html',
        latest_scan=latest_scan,
        posture=posture,
    )
