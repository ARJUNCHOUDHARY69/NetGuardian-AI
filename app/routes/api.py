"""REST JSON & SSE Streaming API Blueprint for NetGuardian AI v2.0."""

from __future__ import annotations

import json
import queue
from datetime import datetime, timezone

from flask import Blueprint, Response, current_app, jsonify, request, stream_with_context
from flask_login import current_user, login_required

from app.extensions import db, event_broker
from app.models.anomaly import AnomalyEvent
from app.models.asset_baseline import AssetBaseline
from app.models.audit_log import AuditLog
from app.models.device import Device
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.wifi_snapshot import WifiSnapshot
from app.routes.scanner import build_topology_payload
from app.services.ai_assistant import AIAssistantService
from app.services.cve_intel import CVEIntelService
from app.services.demo_lab import seed_campus_lab_demo
from app.services.net_diagnostics import get_default_gateways, get_dns_servers, get_network_interfaces, run_latency_pipeline
from app.services.risk_engine import RiskEngine, grade_from_health
from app.services.wifi_service import build_demo_wifi_payload, scan_live_wifi
from app.utils.security import check_rate_limit
from app.utils.validators import VALID_FINDING_STATUSES, normalize_mac, validate_mac

api_bp = Blueprint('api', __name__, url_prefix='/api')


@api_bp.route('/health', methods=['GET'])
def healthcheck():
    return jsonify({'status': 'ok', 'service': 'NetGuardian AI', 'version': '2.0.0'})


@api_bp.route('/chat', methods=['POST'])
@login_required
def chat_assistant():
    limited = check_rate_limit('chat', max_requests=25, window_seconds=60)
    if limited:
        return limited
    data = request.get_json(silent=True) or {}
    message = (data.get('message') or '').strip()
    history = data.get('history') if isinstance(data.get('history'), list) else []

    if not message:
        return jsonify({'reply': 'Please enter a valid security question or prompt.'}), 400

    reply = AIAssistantService.generate_response(message, history=history)
    return jsonify({'reply': reply})


@api_bp.route('/stream/scan/<int:scan_id>')
@login_required
def stream_scan(scan_id: int):
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()

    def generate():
        # If already terminal, emit once and exit
        if scan.status in ('Completed', 'Failed', 'Cancelled'):
            payload = {
                'scan_id': scan.id, 'status': scan.status,
                'progress': scan.progress_pct, 'phase': scan.current_phase,
            }
            yield f'data: {json.dumps(payload)}\n\n'
            return

        q = event_broker.subscribe(scan_id)
        try:
            while True:
                try:
                    event = q.get(timeout=15)
                    yield f'data: {json.dumps(event)}\n\n'
                    if event.get('status') in ('Completed', 'Failed', 'Cancelled'):
                        break
                except queue.Empty:
                    yield ': keepalive\n\n'
                    # Check DB fallback in case event missed
                    s_fresh = db.session.get(Scan, scan_id)
                    if s_fresh and s_fresh.status in ('Completed', 'Failed', 'Cancelled'):
                        yield f'data: {json.dumps({"scan_id": scan_id, "status": s_fresh.status, "progress": s_fresh.progress_pct, "phase": s_fresh.current_phase})}\n\n'
                        break
        finally:
            event_broker.unsubscribe(scan_id, q)

    return Response(
        stream_with_context(generate()),
        mimetype='text/event-stream',
        headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'},
    )


@api_bp.route('/scan/<int:scan_id>/status')
@login_required
def scan_status(scan_id: int):
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()
    return jsonify(scan.to_summary_dict())


@api_bp.route('/topology/<int:scan_id>')
@login_required
def topology_json(scan_id: int):
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()
    return jsonify(build_topology_payload(scan))


@api_bp.route('/wifi/live', methods=['POST', 'GET'])
@login_required
def wifi_live():
    run_latency = request.args.get('latency', '0') == '1'
    mode = request.args.get('mode', 'live').lower()
    save = request.args.get('save', '1') == '1'

    whitelisted = {
        b.identifier.lower()
        for b in AssetBaseline.query.filter_by(user_id=current_user.id, asset_kind='ap', trust_state='Trusted').all()
    }
    if mode == 'demo':
        payload = build_demo_wifi_payload()
    else:
        payload = scan_live_wifi(run_latency=run_latency, whitelisted_bssids=whitelisted)

    if save:
        iface = payload['interface']
        scores = payload['scores']
        snap = WifiSnapshot(
            user_id=current_user.id,
            adapter_name=iface.get('adapter_name') or 'Wi-Fi',
            adapter_description=iface.get('adapter_description') or '',
            connected=bool(iface.get('connected')),
            ssid=iface.get('ssid'),
            bssid=iface.get('bssid'),
            band=iface.get('band'),
            channel=iface.get('channel'),
            radio_type=iface.get('radio_type'),
            authentication=iface.get('authentication'),
            cipher=iface.get('cipher'),
            signal_pct=iface.get('signal_pct'),
            rssi_dbm=iface.get('rssi_dbm'),
            rx_rate_mbps=iface.get('rx_rate_mbps'),
            tx_rate_mbps=iface.get('tx_rate_mbps'),
            health_score=scores['health_score'],
            rf_score=scores['rf_score'],
            security_score=scores['security_score'],
            congestion_score=scores['congestion_score'],
            ux_score=scores['ux_score'],
            recommended_channel_24=payload['spectrum'].get('recommended_24'),
            recommended_channel_5=payload['spectrum'].get('recommended_5'),
            visible_ap_count=len(payload.get('networks', [])),
            issues_count=len(payload.get('issues', [])),
            is_simulation=bool(payload.get('is_simulation')),
            networks_json=json.dumps(payload.get('networks', [])),
            diagnostics_json=json.dumps(payload.get('issues', [])),
            latency_json=json.dumps(payload.get('latency')) if payload.get('latency') else None,
        )
        db.session.add(snap)
        db.session.commit()
        payload['snapshot_id'] = snap.id

    return jsonify(payload)


from app.services.wifi_audit_service import run_full_wifi_audit
from app.routes.wifi import _get_whitelisted_bssids, _persist_audit_snapshot


@api_bp.route('/wifi/audit', methods=['POST', 'GET'])
@login_required
def wifi_audit_api():
    mode = 'demo' if request.args.get('mode', 'live').lower() == 'demo' else 'live'
    run_lat = request.args.get('latency', '1') == '1'
    save = request.args.get('save', '1') == '1'
    audit = run_full_wifi_audit(whitelisted_bssids=_get_whitelisted_bssids(current_user.id), mode=mode, run_latency=run_lat)
    if save:
        snap = _persist_audit_snapshot(current_user.id, audit)
        audit['snapshot_id'] = snap.id
    return jsonify(audit)


@api_bp.route('/latency/probe', methods=['POST', 'GET'])
@login_required
def latency_probe():
    limited = check_rate_limit('latency', max_requests=15, window_seconds=60)
    if limited:
        return limited
    gw = get_default_gateways().get('primary')
    dns = get_dns_servers()
    res = run_latency_pipeline(gw, dns)
    return jsonify(res)


@api_bp.route('/network/interfaces')
@login_required
def network_interfaces():
    return jsonify({'interfaces': get_network_interfaces()})


@api_bp.route('/cve/lookup')
@login_required
def cve_lookup():
    q = (request.args.get('q') or '').strip()
    if not q:
        return jsonify({'results': CVEIntelService.get_catalog()[:12], 'source': 'local_catalog'})
    if not current_app.config.get('ENABLE_LIVE_CVE_API', True):
        hits = [e for e in CVEIntelService.get_catalog() if q.lower() in e['id'].lower() or q.lower() in e['product'].lower() or q.lower() in e['title'].lower()]
        return jsonify({'query': q, 'source': 'local_catalog', 'results': hits})
    res = CVEIntelService.lookup_online(q, nvd_api_key=current_app.config.get('NVD_API_KEY', ''), db_session=db.session)
    return jsonify(res)


@api_bp.route('/findings/<int:finding_id>/status', methods=['POST'])
@login_required
def update_finding_status(finding_id: int):
    data = request.get_json(silent=True) or {}
    new_status = (data.get('status') or '').strip()
    if new_status not in VALID_FINDING_STATUSES:
        return jsonify({'error': f'Invalid status. Allowed: {sorted(VALID_FINDING_STATUSES)}'}), 400

    finding = (
        Finding.query.join(Device).join(Scan)
        .filter(Finding.id == finding_id, Scan.user_id == current_user.id)
        .first_or_404()
    )
    finding.status = new_status
    finding.updated_at = datetime.now(timezone.utc)
    db.session.flush()

    # Recompute device and scan health scores dynamically!
    dev = finding.device
    dev.risk_score = RiskEngine.calculate_device_risk_score(dev.findings)
    scan = dev.scan
    scan.overall_risk_score = RiskEngine.calculate_scan_risk_score(scan.devices)
    scan.health_score = max(0, 100 - scan.overall_risk_score)
    scan.security_grade = grade_from_health(scan.health_score)
    db.session.add(AuditLog(user_id=current_user.id, action='UPDATE_FINDING', target=f'Finding #{finding.id}', details=new_status, ip_address=request.remote_addr))
    db.session.commit()

    return jsonify({
        'id': finding.id,
        'status': finding.status,
        'device_risk_score': dev.risk_score,
        'scan_health_score': scan.health_score,
        'scan_grade': scan.security_grade,
    })


@api_bp.route('/anomalies/<int:anomaly_id>/ack', methods=['POST'])
@login_required
def ack_anomaly(anomaly_id: int):
    ev = AnomalyEvent.query.filter_by(id=anomaly_id, user_id=current_user.id).first_or_404()
    ev.acknowledged = not ev.acknowledged
    ev.acknowledged_at = datetime.now(timezone.utc) if ev.acknowledged else None
    db.session.commit()
    return jsonify({'id': ev.id, 'acknowledged': ev.acknowledged})


@api_bp.route('/baseline/trust', methods=['POST'])
@login_required
def trust_baseline():
    data = request.get_json(silent=True) or {}
    asset_kind = data.get('asset_kind', 'host')
    if asset_kind not in ('host', 'ap'):
        return jsonify({'error': 'asset_kind must be host or ap'}), 400
    raw_id = (data.get('identifier') or '').strip()
    if asset_kind == 'ap':
        ok, clean_id = validate_mac(raw_id)
        if not ok:
            return jsonify({'error': clean_id}), 400
    else:
        clean_id = normalize_mac(raw_id) if ':' in raw_id or '-' in raw_id else raw_id[:64]
        if not clean_id or clean_id == 'N/A':
            return jsonify({'error': 'Valid MAC or IP identifier required.'}), 400

    existing = AssetBaseline.query.filter_by(
        user_id=current_user.id, asset_kind=asset_kind, identifier=clean_id.lower()
    ).first()
    if existing:
        existing.trust_state = data.get('trust_state', 'Trusted')
        existing.label = (data.get('label') or existing.label or '')[:160]
        existing.last_seen = datetime.now(timezone.utc)
        rec = existing
    else:
        rec = AssetBaseline(
            user_id=current_user.id,
            asset_kind=asset_kind,
            identifier=clean_id.lower(),
            ip_address=(data.get('ip_address') or '')[:45],
            label=(data.get('label') or '')[:160],
            vendor=(data.get('vendor') or '')[:160],
            expected_ports_json=json.dumps(data.get('ports', [])),
            trust_state=data.get('trust_state', 'Trusted'),
            notes=(data.get('notes') or 'Added via NetGuardian UI')[:240],
        )
        db.session.add(rec)
    db.session.commit()
    return jsonify({'status': 'saved', 'baseline': rec.to_dict()})


@api_bp.route('/baseline/<int:baseline_id>', methods=['DELETE'])
@login_required
def delete_baseline(baseline_id: int):
    rec = AssetBaseline.query.filter_by(id=baseline_id, user_id=current_user.id).first_or_404()
    db.session.delete(rec)
    db.session.commit()
    return jsonify({'deleted': baseline_id})


@api_bp.route('/demo/seed', methods=['POST'])
@login_required
def demo_seed():
    result = seed_campus_lab_demo(current_user.id, current_app.config['REPORTS_DIR'])
    db.session.add(AuditLog(user_id=current_user.id, action='SEED_DEMO_LAB', target=f"Scan #{result['scan_id']}", ip_address=request.remote_addr))
    db.session.commit()
    return jsonify({'status': 'ok', **result})


@api_bp.route('/search')
@login_required
def command_search():
    """Global command palette (Ctrl+K) search across devices, findings, CVEs, and pages."""
    q = (request.args.get('q') or '').strip().lower()
    uid = current_user.id
    results = []

    nav_items = [
        {'kind': 'Page', 'title': 'Executive Dashboard', 'url': '/dashboard', 'meta': 'NOC/SOC Overview'},
        {'kind': 'Page', 'title': 'Wi-Fi Cloud Studio', 'url': '/wifi/', 'meta': 'RF Spectrum, Heatmap & Self-Healing'},
        {'kind': 'Page', 'title': 'Wi-Fi Security Audit', 'url': '/wifi/audit', 'meta': '10-Control Matrix, Saved Profiles & Improvement Simulator'},
        {'kind': 'Page', 'title': 'Launch Network Audit', 'url': '/scan/new', 'meta': 'Live SSE Subnet Scanner'},
        {'kind': 'Page', 'title': 'Scan History & Diff Compare', 'url': '/scan/compare', 'meta': 'Compare Drift'},
        {'kind': 'Page', 'title': 'Threat & Anomaly Center', 'url': '/threats/', 'meta': 'ARP Spoof, Evil Twin & Isolation Forest'},
        {'kind': 'Page', 'title': 'Vulnerability Intel (CVE/KEV)', 'url': '/vulnerabilities/', 'meta': 'CVSS × EPSS × KEV Triage'},
        {'kind': 'Page', 'title': 'Compliance Posture', 'url': '/compliance/', 'meta': 'NIST CSF 2.0 & CIS v8'},
        {'kind': 'Page', 'title': 'Reports Center', 'url': '/report/', 'meta': 'PDF, HTML, JSON, CSV, SARIF'},
    ]
    q_norm = q.replace('-', '').replace(' ', '')
    for item in nav_items:
        hay = (item['title'] + ' ' + item['meta']).lower()
        hay_norm = hay.replace('-', '').replace(' ', '')
        if not q or q in hay or q_norm in hay_norm:
            results.append(item)

    if q:
        latest_scan = Scan.query.filter_by(user_id=uid, status='Completed').order_by(Scan.started_at.desc()).first()
        if latest_scan:
            for d in latest_scan.devices:
                if q in d.ip_address.lower() or q in (d.hostname or '').lower() or q in (d.vendor or '').lower():
                    results.append({
                        'kind': 'Host', 'title': f'{d.ip_address} ({d.hostname or "Unknown"})',
                        'url': f'/scan/{latest_scan.id}#host-card-{d.id}', 'meta': f'{d.device_type} • Risk {d.risk_score}',
                    })
            for f in Finding.query.join(Device).filter(Device.scan_id == latest_scan.id).limit(80).all():
                if q in f.title.lower() or q in (f.cve_reference or '').lower():
                    results.append({
                        'kind': 'Finding', 'title': f.title,
                        'url': '/vulnerabilities/', 'meta': f'{f.severity} • {f.cve_reference or "Exposure"}',
                    })

    return jsonify({'results': results[:14]})
