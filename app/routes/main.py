from flask import Blueprint, render_template, redirect, url_for
from flask_login import login_required, current_user
from app.models.scan import Scan
from app.models.device import Device
from app.models.port import Port
from app.models.finding import Finding

main_bp = Blueprint('main', __name__)

@main_bp.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    return redirect(url_for('auth.login'))

@main_bp.route('/dashboard')
@login_required
def dashboard():
    user_scans = Scan.query.filter_by(user_id=current_user.id).order_by(Scan.started_at.desc()).all()
    
    if not user_scans:
        return render_template('dashboard/index.html', has_scans=False, stats=None, recent_scans=[])

    recent_scans = user_scans[:5]
    latest_scan = user_scans[0]

    # Calculate real aggregated statistics across user's scans
    scan_ids = [s.id for s in user_scans]
    total_devices = Device.query.filter(Device.scan_id.in_(scan_ids)).count()
    online_devices = Device.query.filter(Device.scan_id.in_(scan_ids), Device.status == 'online').count()
    total_open_ports = Port.query.join(Device).filter(Device.scan_id.in_(scan_ids)).count()
    critical_findings = Finding.query.join(Device).filter(Device.scan_id.in_(scan_ids), Finding.severity == 'Critical').count()
    high_findings = Finding.query.join(Device).filter(Device.scan_id.in_(scan_ids), Finding.severity == 'High').count()
    medium_findings = Finding.query.join(Device).filter(Device.scan_id.in_(scan_ids), Finding.severity == 'Medium').count()
    low_findings = Finding.query.join(Device).filter(Device.scan_id.in_(scan_ids), Finding.severity == 'Low').count()

    stats = {
        'total_scans': len(user_scans),
        'total_devices': total_devices,
        'online_devices': online_devices,
        'total_open_ports': total_open_ports,
        'critical_findings': critical_findings,
        'high_findings': high_findings,
        'medium_findings': medium_findings,
        'low_findings': low_findings,
        'latest_risk_score': latest_scan.overall_risk_score
    }

    return render_template('dashboard/index.html', has_scans=True, stats=stats, recent_scans=recent_scans, latest_scan=latest_scan)
