import json

from flask import Blueprint, Response, current_app, render_template, request, send_file
from flask_login import current_user, login_required

from app.extensions import db
from app.models.asset_baseline import AssetBaseline
from app.models.audit_log import AuditLog
from app.models.wifi_snapshot import WifiSnapshot
from app.services.net_diagnostics import get_network_interfaces
from app.services.remediation_engine import build_router_checklist, build_windows_hardening_script
from app.services.wifi_audit_service import (
    build_tailored_wifi_ps1,
    export_wifi_audit_report,
    run_full_wifi_audit,
)
from app.services.wifi_service import build_demo_wifi_payload, scan_live_wifi

wifi_bp = Blueprint('wifi', __name__, url_prefix='/wifi')


def _get_whitelisted_bssids(user_id: int) -> set[str]:
    return {
        b.identifier.lower()
        for b in AssetBaseline.query.filter_by(user_id=user_id, asset_kind='ap', trust_state='Trusted').all()
    }


def _persist_audit_snapshot(user_id: int, audit: dict) -> WifiSnapshot:
    iface = audit['wifi']['interface']
    scores = audit['wifi']['scores']
    sc = audit['scorecard']
    snap = WifiSnapshot(
        user_id=user_id,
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
        health_score=sc['audit_score'],
        rf_score=scores['rf_score'],
        security_score=scores['security_score'],
        congestion_score=scores['congestion_score'],
        ux_score=scores['ux_score'],
        recommended_channel_24=audit['wifi']['spectrum'].get('recommended_24'),
        recommended_channel_5=audit['wifi']['spectrum'].get('recommended_5'),
        visible_ap_count=len(audit['wifi'].get('networks', [])),
        issues_count=len(audit['wifi'].get('issues', [])),
        grade=sc['grade'],
        audit_controls_passed=sc['passed'],
        audit_controls_total=sc['total'],
        profiles_audited=len(audit['profiles']),
        profiles_flagged=audit['profiles_flagged'],
        is_simulation=bool(audit['is_simulation']),
        networks_json=json.dumps(audit['wifi'].get('networks', [])),
        diagnostics_json=json.dumps(audit['wifi'].get('issues', [])),
        latency_json=json.dumps(audit['wifi'].get('latency')) if audit['wifi'].get('latency') else None,
        audit_json=json.dumps({'scorecard': sc, 'driver': audit['driver'], 'dns_check': audit['dns_check']}),
    )
    db.session.add(snap)
    db.session.commit()
    return snap


@wifi_bp.route('/')
@login_required
def studio():
    mode = request.args.get('mode', '').lower()
    whitelisted = _get_whitelisted_bssids(current_user.id)

    if mode == 'demo':
        data = build_demo_wifi_payload()
    else:
        data = scan_live_wifi(run_latency=False, whitelisted_bssids=whitelisted)

    checklist = build_router_checklist(
        data['spectrum'].get('recommended_24', 1),
        data['spectrum'].get('recommended_5', 36),
    )
    history = WifiSnapshot.query.filter_by(user_id=current_user.id).order_by(WifiSnapshot.created_at.desc()).limit(8).all()
    interfaces = get_network_interfaces()
    return render_template(
        'wifi/index.html',
        wifi=data,
        checklist=checklist,
        history=history,
        interfaces=interfaces,
        whitelisted_bssids=sorted(whitelisted),
    )


@wifi_bp.route('/audit')
@login_required
def audit_page():
    mode = 'demo' if request.args.get('mode', '').lower() == 'demo' else 'live'
    run_lat = request.args.get('latency', '0') == '1'
    save = request.args.get('save', '0') == '1'
    whitelisted = _get_whitelisted_bssids(current_user.id)

    audit = run_full_wifi_audit(whitelisted_bssids=whitelisted, mode=mode, run_latency=run_lat)
    if save:
        _persist_audit_snapshot(current_user.id, audit)
        db.session.add(AuditLog(user_id=current_user.id, action='WIFI_AUDIT', target=audit['wifi']['interface'].get('ssid') or 'Wi-Fi', details=f'mode={mode} score={audit["scorecard"]["audit_score"]}', ip_address=request.remote_addr))
        db.session.commit()

    history = (
        WifiSnapshot.query.filter_by(user_id=current_user.id)
        .order_by(WifiSnapshot.created_at.desc())
        .limit(10)
        .all()
    )
    trend = [
        {
            'label': h.created_at.strftime('%m/%d %H:%M') if h.created_at else f'#{h.id}',
            'health': h.health_score,
            'risk': max(0, 100 - h.health_score),
        }
        for h in reversed(history)
    ]
    return render_template('wifi/audit.html', audit=audit, history=history, trend=trend)


@wifi_bp.route('/audit/export/<string:fmt>')
@login_required
def export_audit(fmt: str):
    fmt = fmt.lower().strip()
    if fmt not in ('pdf', 'html', 'json'):
        return Response('Unsupported format', status=400)
    mode = 'demo' if request.args.get('mode', '').lower() == 'demo' else 'live'
    audit = run_full_wifi_audit(whitelisted_bssids=_get_whitelisted_bssids(current_user.id), mode=mode, run_latency=False)
    meta = export_wifi_audit_report(audit, current_app.config['REPORTS_DIR'], fmt=fmt)
    db.session.add(AuditLog(user_id=current_user.id, action='EXPORT_WIFI_AUDIT', target=meta['filename'], details=fmt, ip_address=request.remote_addr))
    db.session.commit()
    return send_file(meta['filepath'], as_attachment=True, download_name=meta['filename'])


@wifi_bp.route('/audit/script')
@login_required
def download_tailored_audit_script():
    mode = 'demo' if request.args.get('mode', '').lower() == 'demo' else 'live'
    audit = run_full_wifi_audit(whitelisted_bssids=_get_whitelisted_bssids(current_user.id), mode=mode, run_latency=False)
    script = build_tailored_wifi_ps1(audit)
    return Response(
        script,
        mimetype='text/plain',
        headers={'Content-Disposition': 'attachment; filename="netguardian_wifi_audit_fixes.ps1"'},
    )


@wifi_bp.route('/hardening-script')
@login_required
def download_hardening_script():
    dns_ip = request.args.get('dns', '1.1.1.1')
    if dns_ip not in ('1.1.1.1', '9.9.9.9', '8.8.8.8'):
        dns_ip = '1.1.1.1'
    script = build_windows_hardening_script('Cloud Wi-Fi & Local LAN', dns_ip=dns_ip)
    return Response(
        script,
        mimetype='text/plain',
        headers={'Content-Disposition': 'attachment; filename="netguardian_hardening_audit.ps1"'},
    )
