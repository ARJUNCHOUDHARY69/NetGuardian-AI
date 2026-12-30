import json
from datetime import datetime, timezone

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.extensions import db, event_broker
from app.models.audit_log import AuditLog
from app.models.report import Report
from app.models.scan import Scan
from app.services.net_diagnostics import get_network_interfaces, get_primary_local_subnet
from app.services.scan_manager import start_background_scan
from app.utils.validators import VALID_SCAN_DEPTHS, validate_target_subnet

scanner_bp = Blueprint('scanner', __name__, url_prefix='/scan')


@scanner_bp.route('/')
@login_required
def list_scans():
    scans = Scan.query.filter_by(user_id=current_user.id).order_by(Scan.started_at.desc()).all()
    return render_template('scanner/list.html', scans=scans)


@scanner_bp.route('/new', methods=['GET', 'POST'])
@login_required
def new_scan():
    interfaces = get_network_interfaces()
    default_subnet = get_primary_local_subnet()

    if request.method == 'POST':
        target_input = request.form.get('target_subnet', '').strip()
        auth_check = request.form.get('authorized_check')
        scan_depth = request.form.get('scan_depth', 'comprehensive').strip().lower()
        if scan_depth not in VALID_SCAN_DEPTHS:
            scan_depth = 'comprehensive'

        if not auth_check:
            flash('You must confirm explicit written authorization to audit the target network.', 'danger')
            return render_template('scanner/new.html', target_subnet=target_input, interfaces=interfaces, default_subnet=default_subnet)

        is_valid, sanitized = validate_target_subnet(
            target_input,
            allow_public_cidr=current_app.config.get('ALLOW_PUBLIC_SUBNET_SCANS', False),
        )
        if not is_valid:
            flash(sanitized, 'danger')
            return render_template('scanner/new.html', target_subnet=target_input, interfaces=interfaces, default_subnet=default_subnet)

        depth_labels = {
            'discovery': 'Fast Host Discovery',
            'fast': 'Fast Port Audit',
            'comprehensive': 'Comprehensive + TLS/HTTP Audit',
            'vulnerability': 'Deep Vulnerability & CVE Audit',
        }
        scan = Scan(
            user_id=current_user.id,
            target_subnet=sanitized,
            scan_type=depth_labels[scan_depth],
            scan_depth=scan_depth,
            status='Pending',
            progress_pct=0,
            current_phase='Queued for execution',
            started_at=datetime.now(timezone.utc),
        )
        db.session.add(scan)
        db.session.flush()
        db.session.add(AuditLog(user_id=current_user.id, action='START_SCAN', target=sanitized, details=f'depth={scan_depth}', ip_address=request.remote_addr))
        db.session.commit()

        start_background_scan(current_app._get_current_object(), scan.id, sanitized, scan_depth, current_user.id)
        return redirect(url_for('scanner.scan_detail', scan_id=scan.id))

    return render_template('scanner/new.html', interfaces=interfaces, default_subnet=default_subnet)


def build_topology_payload(scan: Scan) -> dict:
    """Constructs rich interactive topology graph JSON with lateral attack-path links."""
    nodes = [{
        'id': 'gw_root',
        'label': f'Subnet\n{scan.target_subnet}',
        'ip': scan.target_subnet,
        'hostname': 'Broadcast Domain',
        'vendor': 'Subnet Root',
        'device_type': 'Network Gateway',
        'os_guess': '',
        'type': 'gateway',
        'risk': 0,
        'centrality': 1.0,
        'anomaly_score': 0.0,
        'is_anomalous': False,
        'ports': [],
        'findings_count': 0,
        'trust_state': 'Trusted',
    }]
    edges = []
    gw_dev = next((d for d in scan.devices if d.is_gateway), None)
    pivot_ports = {22, 135, 139, 445, 3389, 5900, 3306, 5432, 6379, 27017, 2375}

    for dev in scan.devices:
        dtype = (dev.device_type or '').lower()
        if dev.is_gateway or 'router' in dtype or 'gateway' in dtype:
            ntype = 'router'
        elif 'access point' in dtype:
            ntype = 'ap'
        elif 'camera' in dtype or 'iot' in dtype or 'sensor' in dtype:
            ntype = 'iot'
        elif 'printer' in dtype:
            ntype = 'printer'
        elif 'server' in dtype or 'database' in dtype or 'container' in dtype:
            ntype = 'server'
        else:
            ntype = 'host'

        nodes.append({
            'id': dev.id,
            'label': dev.ip_address,
            'ip': dev.ip_address,
            'hostname': dev.hostname or 'Unknown',
            'mac': dev.mac_address or 'N/A',
            'vendor': dev.vendor or 'Unknown Vendor',
            'device_type': dev.device_type or 'Host',
            'os_guess': dev.os_guess or 'Unknown OS',
            'vlan': dev.vlan_zone or 'LAN',
            'type': ntype,
            'risk': dev.risk_score or 0,
            'centrality': round(dev.centrality_score or 0.0, 3),
            'anomaly_score': round(dev.anomaly_score or 0.0, 3),
            'is_anomalous': bool(dev.is_anomalous),
            'trust_state': dev.trust_state or 'Unknown',
            'rtt_ms': dev.rtt_ms,
            'ports': [p.port_number for p in dev.ports],
            'findings_count': len([f for f in dev.findings if f.status in ('Open', 'In Progress')]),
            'kev_count': len([f for f in dev.findings if f.is_kev]),
        })
        parent_id = 'gw_root' if (dev.is_gateway or not gw_dev) else gw_dev.id
        edges.append({'from': parent_id, 'to': dev.id, 'kind': 'uplink' if dev.is_gateway else 'lan', 'label': dev.vlan_zone or ''})

    # Lateral pivot attack-path edges (shared high-risk management/DB ports)
    dev_list = list(scan.devices)
    for i, d1 in enumerate(dev_list):
        p1 = {p.port_number for p in d1.ports} & pivot_ports
        if not p1:
            continue
        for d2 in dev_list[i + 1:]:
            shared = sorted(p1 & {p.port_number for p in d2.ports})
            if shared:
                edges.append({
                    'from': d1.id, 'to': d2.id, 'kind': 'lateral',
                    'label': f'TCP/{",".join(str(x) for x in shared[:2])}',
                })
    return {'nodes': nodes, 'edges': edges}


@scanner_bp.route('/<int:scan_id>')
@login_required
def scan_detail(scan_id: int):
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()
    reports = Report.query.filter_by(scan_id=scan.id).order_by(Report.generated_at.desc()).all()
    topology_data = build_topology_payload(scan)

    all_findings = sorted(
        [(d, f) for d in scan.devices for f in d.findings],
        key=lambda pair: (not pair[1].is_kev, -(pair[1].priority_score or 0)),
    )

    # Parse TLS/HTTP telemetry per port for clean UI inspection
    port_details = {}
    for d in scan.devices:
        for p in d.ports:
            port_details[p.id] = {
                'tls': json.loads(p.tls_json) if p.tls_json else None,
                'http': json.loads(p.http_headers_json) if p.http_headers_json else None,
            }

    return render_template(
        'scanner/detail.html',
        scan=scan,
        reports=reports,
        topology_data=topology_data,
        all_findings=all_findings,
        port_details=port_details,
    )


@scanner_bp.route('/compare')
@login_required
def compare_scans():
    scans = Scan.query.filter_by(user_id=current_user.id, status='Completed').order_by(Scan.started_at.desc()).all()
    base_id = request.args.get('base', type=int)
    curr_id = request.args.get('curr', type=int)

    diff = None
    base_scan = curr_scan = None
    if len(scans) >= 2:
        curr_scan = db.session.get(Scan, curr_id) if curr_id else scans[0]
        base_scan = db.session.get(Scan, base_id) if base_id else scans[1]
        if curr_scan and base_scan and curr_scan.user_id == current_user.id and base_scan.user_id == current_user.id:
            b_ips = {d.ip_address: d for d in base_scan.devices}
            c_ips = {d.ip_address: d for d in curr_scan.devices}
            new_hosts = [c_ips[ip] for ip in sorted(set(c_ips) - set(b_ips))]
            removed_hosts = [b_ips[ip] for ip in sorted(set(b_ips) - set(c_ips))]
            port_changes = []
            for ip in sorted(set(c_ips) & set(b_ips)):
                bp = {p.port_number for p in b_ips[ip].ports}
                cp = {p.port_number for p in c_ips[ip].ports}
                added = sorted(cp - bp)
                closed = sorted(bp - cp)
                if added or closed:
                    port_changes.append({'ip': ip, 'added': added, 'closed': closed})
            diff = {
                'health_delta': curr_scan.health_score - base_scan.health_score,
                'risk_delta': curr_scan.overall_risk_score - base_scan.overall_risk_score,
                'new_hosts': new_hosts,
                'removed_hosts': removed_hosts,
                'port_changes': port_changes,
            }

    return render_template('scanner/compare.html', scans=scans, base_scan=base_scan, curr_scan=curr_scan, diff=diff)


@scanner_bp.route('/<int:scan_id>/cancel', methods=['POST'])
@login_required
def cancel_scan(scan_id: int):
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()
    if scan.status == 'Running':
        event_broker.request_cancel(scan.id)
        flash(f'Cancellation requested for Scan #{scan_id}.', 'warning')
    return redirect(url_for('scanner.scan_detail', scan_id=scan_id))


@scanner_bp.route('/<int:scan_id>/delete', methods=['POST'])
@login_required
def delete_scan(scan_id: int):
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()
    db.session.delete(scan)
    db.session.add(AuditLog(user_id=current_user.id, action='DELETE_SCAN', target=f'Scan #{scan_id}', ip_address=request.remote_addr))
    db.session.commit()
    flash(f'Scan #{scan_id} and associated telemetry deleted.', 'info')
    return redirect(url_for('scanner.list_scans'))
