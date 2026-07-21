from datetime import datetime
from flask import Blueprint, render_template, request, redirect, url_for, flash, current_app
from flask_login import login_required, current_user
from app import db
from app.models.scan import Scan
from app.models.device import Device
from app.models.port import Port
from app.models.finding import Finding
from app.models.report import Report
from app.utils.validators import validate_target_subnet
from app.services.scanner_service import ScannerService
from app.services.risk_engine import RiskEngine
from app.services.pdf_service import PDFReportGenerator

scanner_bp = Blueprint('scanner', __name__, url_prefix='/scan')

@scanner_bp.route('/')
@login_required
def list_scans():
    scans = Scan.query.filter_by(user_id=current_user.id).order_by(Scan.started_at.desc()).all()
    return render_template('scanner/list.html', scans=scans)

@scanner_bp.route('/new', methods=['GET', 'POST'])
@login_required
def new_scan():
    if request.method == 'POST':
        target_input = request.form.get('target_subnet', '').strip()
        auth_check = request.form.get('authorized_check')

        if not auth_check:
            flash('You must confirm explicit authorization to scan the target network.', 'danger')
            return render_template('scanner/new.html', target_subnet=target_input)

        is_valid, validated_subnet_or_err = validate_target_subnet(target_input)
        if not is_valid:
            flash(validated_subnet_or_err, 'danger')
            return render_template('scanner/new.html', target_subnet=target_input)

        target_subnet = validated_subnet_or_err
        scan_depth = request.form.get('scan_depth', 'comprehensive')
        scan_type_label = f"{scan_depth.capitalize()} Audit"

        # Create Scan record in DB
        scan = Scan(
            user_id=current_user.id,
            target_subnet=target_subnet,
            scan_type=scan_type_label,
            status='Running',
            started_at=datetime.utcnow()
        )
        db.session.add(scan)
        db.session.commit()

        try:
            # Execute Scanner Service
            scanner = ScannerService()
            discovered_hosts = scanner.execute_scan(target_subnet, scan_depth=scan_depth)

            total_open_ports = 0
            device_records = []

            for host in discovered_hosts:
                dev = Device(
                    scan_id=scan.id,
                    ip_address=host['ip'],
                    hostname=host['hostname'],
                    mac_address=host['mac'],
                    vendor=host.get('vendor_info', host['vendor']),
                    status=host['status']
                )
                db.session.add(dev)
                db.session.flush() # get dev.id

                # Ports
                for p in host['ports']:
                    total_open_ports += 1
                    port_rec = Port(
                        device_id=dev.id,
                        port_number=p['port'],
                        protocol=p['protocol'],
                        service_name=p['service'],
                        service_version=p['version'],
                        state=p['state']
                    )
                    db.session.add(port_rec)

                # Risk Findings
                risk_findings = RiskEngine.evaluate_device_risks(host['ports'])
                for rf in risk_findings:
                    finding_rec = Finding(
                        device_id=dev.id,
                        severity=rf['severity'],
                        title=rf['title'],
                        description=rf['description'],
                        remediation=rf['remediation']
                    )
                    db.session.add(finding_rec)

                device_records.append(dev)

            # Update scan metadata
            scan.total_hosts = len(discovered_hosts)
            scan.open_ports_count = total_open_ports
            scan.overall_risk_score = RiskEngine.calculate_scan_risk_score(device_records)
            scan.status = 'Completed'
            scan.completed_at = datetime.utcnow()
            db.session.commit()

            # Generate PDF Report
            pdf_filename = f"netguardian_audit_scan_{scan.id}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
            pdf_filepath = str(current_app.config['REPORTS_DIR'] / pdf_filename)
            PDFReportGenerator.generate_scan_report(scan, pdf_filepath)

            report_rec = Report(
                scan_id=scan.id,
                filename=pdf_filename,
                filepath=pdf_filepath,
                generated_at=datetime.utcnow()
            )
            db.session.add(report_rec)
            db.session.commit()

            flash(f"Audit completed successfully for {target_subnet}. Discovered {len(discovered_hosts)} active hosts and {total_open_ports} open ports.", 'success')
            return redirect(url_for('scanner.scan_detail', scan_id=scan.id))

        except Exception as e:
            db.session.rollback()
            scan.status = 'Failed'
            db.session.commit()
            flash(f"Scan failed: {str(e)}", 'danger')
            return redirect(url_for('scanner.list_scans'))

    return render_template('scanner/new.html')

@scanner_bp.route('/<int:scan_id>')
@login_required
def scan_detail(scan_id):
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()
    report = Report.query.filter_by(scan_id=scan.id).first()

    # Build clean topology network graph JSON dataset
    nodes = [
        {
            'id': 0,
            'label': f"Subnet Gateway\n{scan.target_subnet}",
            'color': {'background': '#0284c7', 'border': '#38bdf8', 'highlight': {'background': '#0369a1', 'border': '#7dd3fc'}},
            'shape': 'hexagon',
            'size': 30,
            'font': {'color': '#ffffff', 'face': 'Plus Jakarta Sans', 'size': 14}
        }
    ]
    edges = []

    for dev in scan.devices:
        has_crit = any(f.severity == 'Critical' for f in dev.findings)
        has_high = any(f.severity == 'High' for f in dev.findings)

        color = '#38bdf8'
        border = '#0284c7'
        if has_crit:
            color = '#ef4444'
            border = '#b91c1c'
        elif has_high:
            color = '#f97316'
            border = '#c2410c'

        vendor_label = dev.vendor or 'Generic Host'
        nodes.append({
            'id': dev.id,
            'label': f"{dev.ip_address}\n({vendor_label})",
            'title': f"IP: {dev.ip_address} | Host: {dev.hostname or 'N/A'} | Ports: {len(dev.ports)}",
            'color': {'background': color, 'border': border, 'highlight': {'background': '#60a5fa', 'border': '#93c5fd'}},
            'shape': 'dot',
            'size': 22,
            'font': {'color': '#f8fafc', 'face': 'Inter', 'size': 12}
        })
        edges.append({
            'from': 0,
            'to': dev.id,
            'color': {'color': 'rgba(56, 189, 248, 0.4)', 'highlight': '#38bdf8'},
            'width': 2,
            'dashes': True
        })

    topology_data = {'nodes': nodes, 'edges': edges}
    return render_template('scanner/detail.html', scan=scan, report=report, topology_data=topology_data)

@scanner_bp.route('/<int:scan_id>/delete', methods=['POST'])
@login_required
def delete_scan(scan_id):
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()
    db.session.delete(scan)
    db.session.commit()
    flash(f"Scan #{scan_id} and related audit telemetry removed.", 'info')
    return redirect(url_for('scanner.list_scans'))
