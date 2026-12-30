import json

from flask import Blueprint, redirect, render_template, url_for
from flask_login import current_user, login_required

from app.models.anomaly import AnomalyEvent
from app.models.device import Device
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.wifi_snapshot import WifiSnapshot
from app.services.risk_engine import aggregate_compliance_posture

main_bp = Blueprint('main', __name__)


@main_bp.route('/')
def index():
    return redirect(url_for('main.dashboard'))


@main_bp.route('/dashboard')
@login_required
def dashboard():
    uid = current_user.id
    user_scans = Scan.query.filter_by(user_id=uid).order_by(Scan.started_at.desc()).all()
    latest_wifi = WifiSnapshot.query.filter_by(user_id=uid).order_by(WifiSnapshot.created_at.desc()).first()
    recent_anomalies = (
        AnomalyEvent.query.filter_by(user_id=uid)
        .order_by(AnomalyEvent.acknowledged.asc(), AnomalyEvent.score.desc(), AnomalyEvent.created_at.desc())
        .limit(6)
        .all()
    )

    if not user_scans:
        return render_template(
            'dashboard/index.html',
            has_scans=False,
            stats=None,
            recent_scans=[],
            latest_scan=None,
            latest_wifi=latest_wifi,
            recent_anomalies=recent_anomalies,
            top_findings=[],
            trend_data=[],
            compliance=None,
            topology_preview={'nodes': [], 'edges': []},
        )

    latest_scan = next((s for s in user_scans if s.status == 'Completed' and s.total_hosts > 0), user_scans[0])
    recent_scans = user_scans[:6]

    # Compute accurate stats from the latest completed scan (no double-counting hosts across history!)
    latest_findings = (
        Finding.query.join(Device)
        .filter(Device.scan_id == latest_scan.id)
        .order_by(Finding.is_kev.desc(), Finding.priority_score.desc())
        .all()
    )
    open_findings = [f for f in latest_findings if f.status in ('Open', 'In Progress')]

    stats = {
        'total_scans': len(user_scans),
        'total_devices': latest_scan.total_hosts,
        'online_devices': sum(1 for d in latest_scan.devices if d.status == 'online'),
        'total_open_ports': latest_scan.open_ports_count,
        'critical_findings': sum(1 for f in open_findings if f.severity == 'Critical'),
        'high_findings': sum(1 for f in open_findings if f.severity == 'High'),
        'medium_findings': sum(1 for f in open_findings if f.severity == 'Medium'),
        'low_findings': sum(1 for f in open_findings if f.severity == 'Low'),
        'kev_count': sum(1 for f in open_findings if f.is_kev),
        'latest_risk_score': latest_scan.overall_risk_score,
        'health_score': latest_scan.health_score,
        'security_grade': latest_scan.security_grade,
        'open_anomalies': AnomalyEvent.query.filter_by(user_id=uid, acknowledged=False).count(),
        'wifi_health': latest_wifi.health_score if latest_wifi else None,
        'is_simulation': latest_scan.is_simulation,
    }

    # Historical posture trend (chronological)
    completed_chrono = [s for s in reversed(user_scans) if s.status == 'Completed'][-10:]
    trend_data = [
        {
            'label': s.started_at.strftime('%b %d') if s.started_at else f'#{s.id}',
            'health': s.health_score,
            'risk': s.overall_risk_score,
            'hosts': s.total_hosts,
            'critical': s.critical_count,
        }
        for s in completed_chrono
    ]

    compliance = aggregate_compliance_posture(latest_findings)

    # Compact topology preview payload for NOC Overview card
    nodes = [{
        'id': 'gw',
        'label': latest_scan.target_subnet,
        'type': 'gateway',
        'risk': 0,
        'ports': 0,
        'ip': latest_scan.target_subnet,
        'vendor': 'Subnet Root',
    }]
    edges = []
    gw_dev = next((d for d in latest_scan.devices if d.is_gateway), None)
    for d in latest_scan.devices[:14]:
        nodes.append({
            'id': d.id,
            'label': d.ip_address.split('.')[-1] if '.' in d.ip_address else d.ip_address,
            'ip': d.ip_address,
            'hostname': d.hostname or 'Unknown',
            'vendor': d.vendor or 'Unknown',
            'type': 'gateway' if d.is_gateway else ('ap' if 'access point' in (d.device_type or '').lower() else ('iot' if any(k in (d.device_type or '').lower() for k in ('camera', 'iot', 'printer')) else 'host')),
            'risk': d.risk_score or 0,
            'ports': len(d.ports),
            'is_anomalous': bool(d.is_anomalous),
        })
        edges.append({
            'from': 'gw' if (d.is_gateway or not gw_dev) else gw_dev.id,
            'to': d.id,
            'kind': 'uplink' if d.is_gateway else 'lan',
        })

    return render_template(
        'dashboard/index.html',
        has_scans=True,
        stats=stats,
        recent_scans=recent_scans,
        latest_scan=latest_scan,
        latest_wifi=latest_wifi,
        recent_anomalies=recent_anomalies,
        top_findings=open_findings[:6],
        trend_data=trend_data,
        compliance=compliance,
        topology_preview={'nodes': nodes, 'edges': edges},
    )
