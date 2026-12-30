"""Background asynchronous scan manager with real-time SSE progress streaming."""

from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timezone

from flask import Flask

from app.extensions import db, event_broker
from app.models.anomaly import AnomalyEvent
from app.models.asset_baseline import AssetBaseline
from app.models.device import Device
from app.models.finding import Finding
from app.models.port import Port
from app.models.report import Report
from app.models.scan import Scan
from app.services.anomaly_engine import score_scan_anomalies
from app.services.report_service import generate_report_file
from app.services.risk_engine import RiskEngine, grade_from_health
from app.services.scanner_service import ScannerService

logger = logging.getLogger('ScanManager')

_active_lock = threading.Lock()
_active_scans: dict[int, threading.Thread] = {}


def start_background_scan(app: Flask, scan_id: int, target_subnet: str, scan_depth: str, user_id: int) -> None:
    """Spawns a daemon worker thread executing the audit and publishing SSE telemetry."""
    event_broker.register_cancel_flag(scan_id)

    def _worker() -> None:
        with app.app_context():
            scan = db.session.get(Scan, scan_id)
            if not scan:
                return
            try:
                scanner = ScannerService()
                scan.status = 'Running'
                scan.engine_used = scanner.engine_label
                scan.current_phase = 'Initializing defensive discovery engine...'
                scan.progress_pct = 2
                db.session.commit()

                event_broker.publish(scan_id, {
                    'scan_id': scan_id, 'status': 'Running', 'progress': 2,
                    'phase': scan.current_phase, 'engine': scanner.engine_label,
                })

                def on_progress(pct: int, msg: str, extra: dict | None = None) -> None:
                    event_broker.publish(scan_id, {
                        'scan_id': scan_id, 'status': 'Running', 'progress': pct,
                        'phase': msg, 'extra': extra or {},
                    })
                    try:
                        s_row = db.session.get(Scan, scan_id)
                        if s_row and s_row.status == 'Running':
                            s_row.progress_pct = pct
                            s_row.current_phase = msg[:120]
                            db.session.commit()
                    except Exception:
                        db.session.rollback()

                discovered = scanner.execute_scan(
                    target_subnet=target_subnet,
                    scan_depth=scan_depth,
                    progress_cb=on_progress,
                    cancel_check=lambda: event_broker.is_cancelled(scan_id),
                    max_hosts=app.config.get('MAX_HOSTS_PER_SCAN', 256),
                )

                if event_broker.is_cancelled(scan_id):
                    scan = db.session.get(Scan, scan_id)
                    if scan:
                        scan.status = 'Cancelled'
                        scan.current_phase = 'Cancelled by operator'
                        scan.completed_at = datetime.now(timezone.utc)
                        db.session.commit()
                    event_broker.publish(scan_id, {'scan_id': scan_id, 'status': 'Cancelled', 'progress': 100, 'phase': 'Cancelled by operator'})
                    return

                on_progress(95, 'Running Risk Engine, CVE/KEV correlation, and ML Isolation Forest...')

                # Load previous scan IP->MAC map and trusted baselines for drift detection
                prev_scan = (
                    Scan.query.filter(Scan.user_id == user_id, Scan.id != scan_id, Scan.status == 'Completed', Scan.is_simulation.is_(False))
                    .order_by(Scan.started_at.desc())
                    .first()
                )
                prev_ip_mac: dict[str, str] = {}
                if prev_scan:
                    for pd in prev_scan.devices:
                        if pd.mac_address and pd.mac_address != 'N/A':
                            prev_ip_mac[pd.ip_address] = pd.mac_address

                baseline_rows = AssetBaseline.query.filter_by(user_id=user_id, asset_kind='host').all()
                baselines_map = {b.identifier.lower(): b for b in baseline_rows}

                # Persist devices, ports, findings
                total_ports = 0
                crit = high = med = low = kev_total = total_findings = 0
                device_records: list[Device] = []

                for host in discovered:
                    mac_key = (host.get('mac') or 'N/A').lower()
                    trust = 'Unknown'
                    if mac_key != 'n/a' and mac_key in baselines_map:
                        trust = baselines_map[mac_key].trust_state
                    elif host['ip'] in baselines_map:
                        trust = baselines_map[host['ip']].trust_state

                    dev = Device(
                        scan_id=scan_id,
                        ip_address=host['ip'],
                        hostname=host.get('hostname') or 'Unknown',
                        mac_address=host.get('mac') or 'N/A',
                        vendor=host.get('vendor') or 'Unknown Vendor',
                        device_type=host.get('device_type') or 'General Network Host',
                        os_guess=host.get('os_guess') or 'Unknown OS',
                        status=host.get('status') or 'online',
                        discovery_method=host.get('discovery_method') or 'TCP/ARP',
                        is_gateway=bool(host.get('is_gateway')),
                        is_randomized_mac=bool(host.get('is_randomized_mac')),
                        trust_state=trust,
                        rtt_ms=host.get('rtt_ms'),
                    )
                    db.session.add(dev)
                    db.session.flush()

                    for p in host.get('ports', []):
                        total_ports += 1
                        db.session.add(Port(
                            device_id=dev.id,
                            port_number=int(p['port']),
                            protocol=p.get('protocol', 'tcp'),
                            service_name=p.get('service', 'unknown'),
                            service_version=p.get('version', ''),
                            banner=p.get('banner', ''),
                            state=p.get('state', 'open'),
                            is_encrypted=bool(p.get('is_encrypted')),
                            tls_json=json.dumps(p['tls_info']) if p.get('tls_info') else None,
                            http_headers_json=json.dumps(p['http_info']) if p.get('http_info') else None,
                        ))

                    risk_findings = RiskEngine.evaluate_device_risks(
                        host.get('ports', []), os_guess=dev.os_guess, device_type=dev.device_type
                    )
                    for rf in risk_findings:
                        total_findings += 1
                        if rf['severity'] == 'Critical':
                            crit += 1
                        elif rf['severity'] == 'High':
                            high += 1
                        elif rf['severity'] == 'Medium':
                            med += 1
                        else:
                            low += 1
                        if rf.get('is_kev'):
                            kev_total += 1
                        fp = f"{dev.ip_address}:{rf['title']}:{rf.get('cve_reference') or ''}"[:128]
                        db.session.add(Finding(
                            device_id=dev.id,
                            severity=rf['severity'],
                            category=rf.get('category', 'Network Exposure'),
                            title=rf['title'],
                            description=rf['description'],
                            evidence=rf.get('evidence'),
                            remediation=rf['remediation'],
                            remediation_cmd=rf.get('remediation_cmd'),
                            cve_reference=rf.get('cve_reference'),
                            cvss_score=rf.get('cvss_score', 0.0),
                            epss_score=rf.get('epss_score', 0.0),
                            is_kev=bool(rf.get('is_kev')),
                            priority_score=rf.get('priority_score', 0.0),
                            mitre_id=rf.get('mitre_id'),
                            nist_control=rf.get('nist_control'),
                            cis_control=rf.get('cis_control'),
                            status='Open',
                            fingerprint=fp,
                        ))
                    db.session.flush()
                    dev.risk_score = RiskEngine.calculate_device_risk_score(dev.findings)
                    device_records.append(dev)

                # Graph centrality / blast radius
                centrality_map = RiskEngine.compute_attack_graph_metrics(device_records)
                for dev in device_records:
                    dev.centrality_score = centrality_map.get(dev.id, 0.0)

                # ML Isolation Forest & Baseline Drift anomalies
                anomaly_events, ml_scores = score_scan_anomalies(
                    device_records, existing_baselines=baselines_map, previous_ip_mac=prev_ip_mac
                )
                for dev in device_records:
                    s_val, is_anom = ml_scores.get(dev.id, (0.0, False))
                    dev.anomaly_score = s_val
                    dev.is_anomalous = is_anom

                for ev in anomaly_events:
                    db.session.add(AnomalyEvent(
                        user_id=user_id,
                        scan_id=scan_id,
                        event_type=ev['event_type'],
                        severity=ev['severity'],
                        title=ev['title'],
                        description=ev['description'],
                        source_ip=ev.get('source_ip'),
                        source_mac=ev.get('source_mac'),
                        score=ev.get('score', 0.0),
                        evidence_json=ev.get('evidence_json'),
                        remediation=ev.get('remediation'),
                        is_simulation=False,
                    ))

                # Update Scan aggregates
                scan = db.session.get(Scan, scan_id)
                scan.total_hosts = len(device_records)
                scan.open_ports_count = total_ports
                scan.findings_count = total_findings
                scan.critical_count = crit
                scan.high_count = high
                scan.medium_count = med
                scan.low_count = low
                scan.kev_count = kev_total
                scan.anomalies_count = len(anomaly_events)
                scan.overall_risk_score = RiskEngine.calculate_scan_risk_score(device_records)
                scan.health_score = max(0, 100 - scan.overall_risk_score)
                scan.security_grade = grade_from_health(scan.health_score)
                scan.status = 'Completed'
                scan.progress_pct = 100
                scan.current_phase = 'Audit completed successfully'
                scan.completed_at = datetime.now(timezone.utc)
                db.session.commit()

                # Auto-compile executive PDF report
                try:
                    rep_meta = generate_report_file(scan, app.config['REPORTS_DIR'], 'pdf')
                    db.session.add(Report(
                        scan_id=scan.id,
                        filename=rep_meta['filename'],
                        filepath=rep_meta['filepath'],
                        report_format='pdf',
                        sha256_checksum=rep_meta['sha256'],
                        file_size_bytes=rep_meta['size'],
                    ))
                    db.session.commit()
                except Exception as rep_exc:
                    logger.warning(f'Auto PDF generation warning: {rep_exc}')

                event_broker.publish(scan_id, {
                    'scan_id': scan_id, 'status': 'Completed', 'progress': 100,
                    'phase': 'Audit complete — redirecting to telemetry report...',
                    'hosts': scan.total_hosts, 'ports': scan.open_ports_count,
                    'health_score': scan.health_score, 'grade': scan.security_grade,
                })
            except Exception as exc:
                logger.exception(f'Background scan #{scan_id} failed: {exc}')
                db.session.rollback()
                scan = db.session.get(Scan, scan_id)
                if scan:
                    scan.status = 'Failed'
                    scan.error_message = str(exc)[:500]
                    scan.current_phase = 'Audit failed'
                    scan.completed_at = datetime.now(timezone.utc)
                    db.session.commit()
                event_broker.publish(scan_id, {
                    'scan_id': scan_id, 'status': 'Failed', 'progress': 100,
                    'phase': f'Scan failed: {str(exc)[:140]}',
                })
            finally:
                event_broker.clear_scan(scan_id)
                with _active_lock:
                    _active_scans.pop(scan_id, None)

    t = threading.Thread(target=_worker, name=f'scan-{scan_id}', daemon=True)
    with _active_lock:
        _active_scans[scan_id] = t
    t.start()
