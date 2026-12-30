"""
Explicit, clearly-labeled Campus / Office Lab Simulation Generator.
Used for live academic viva presentations, UI previews, and offline testing
WITHOUT touching unauthorized external networks. Every seeded record sets `is_simulation=True`.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from app.extensions import db
from app.models.anomaly import AnomalyEvent
from app.models.asset_baseline import AssetBaseline
from app.models.device import Device
from app.models.finding import Finding
from app.models.port import Port
from app.models.report import Report
from app.models.scan import Scan
from app.models.wifi_snapshot import WifiSnapshot
from app.services.anomaly_engine import score_scan_anomalies
from app.services.report_service import generate_report_file
from app.services.risk_engine import RiskEngine, grade_from_health
from app.services.wifi_service import build_demo_wifi_payload


def seed_campus_lab_demo(user_id: int, reports_dir) -> dict:
    """Populates a rich, realistic multi-scan historical dataset clearly tagged as simulation."""
    # Remove any prior simulation records for this user so demo stays crisp & idempotent
    for old_scan in Scan.query.filter_by(user_id=user_id, is_simulation=True).all():
        db.session.delete(old_scan)
    for old_anom in AnomalyEvent.query.filter_by(user_id=user_id, is_simulation=True).all():
        db.session.delete(old_anom)
    for old_wifi in WifiSnapshot.query.filter_by(user_id=user_id, is_simulation=True).all():
        db.session.delete(old_wifi)
    db.session.commit()

    now = datetime.now(timezone.utc)

    # Create 2 lightweight historical baseline scans for posture trend graph!
    hist_specs = [
        (now - timedelta(days=14), 52, 48, 'D', 6, 14, 1, 2, 2, 2),
        (now - timedelta(days=7), 38, 62, 'C', 7, 17, 1, 2, 3, 2),
    ]
    for started, risk, health, grade, hosts, ports, c, h, m, lo in hist_specs:
        hs = Scan(
            user_id=user_id,
            target_subnet='192.168.10.0/24',
            scan_type='Comprehensive Audit',
            scan_depth='comprehensive',
            engine_used='Campus Lab Simulation',
            status='Completed',
            progress_pct=100,
            current_phase='Audit completed',
            total_hosts=hosts,
            open_ports_count=ports,
            findings_count=c + h + m + lo,
            critical_count=c,
            high_count=h,
            medium_count=m,
            low_count=lo,
            kev_count=1 if c else 0,
            anomalies_count=1,
            overall_risk_score=risk,
            health_score=health,
            security_grade=grade,
            is_simulation=True,
            started_at=started,
            completed_at=started + timedelta(seconds=18),
        )
        db.session.add(hs)
    db.session.commit()

    # Seed main comprehensive enterprise lab scan
    scan = Scan(
        user_id=user_id,
        target_subnet='192.168.10.0/24',
        scan_type='Comprehensive + CVE/TLS Audit',
        scan_depth='vulnerability',
        engine_used='Campus Lab Simulation (Offline)',
        status='Running',
        progress_pct=100,
        current_phase='Finalizing simulation',
        is_simulation=True,
        started_at=now - timedelta(minutes=2),
    )
    db.session.add(scan)
    db.session.flush()

    lab_hosts = [
        {
            'ip': '192.168.10.1', 'hostname': 'gw-core.campus.lab', 'mac': '18:e8:29:44:10:01',
            'vendor': 'Ubiquiti Networks', 'type': 'Network Router / Gateway', 'os': 'Linux (UniFi OS)',
            'is_gw': True, 'vlan': 'Core VLAN 1', 'rtt': 2.1, 'trust': 'Trusted', 'rand_mac': False,
            'ports': [
                {'port': 22, 'service': 'ssh', 'version': 'OpenSSH_9.3p1 Ubuntu', 'banner': 'SSH-2.0-OpenSSH_9.3p1', 'is_encrypted': True},
                {'port': 53, 'service': 'domain', 'version': 'dnsmasq 2.89', 'banner': 'dnsmasq', 'is_encrypted': False},
                {'port': 80, 'service': 'http', 'version': 'nginx/1.22.1', 'banner': 'nginx/1.22.1', 'is_encrypted': False, 'http_info': {'reachable': True, 'is_admin_panel': True, 'title': 'Router Admin Console', 'server': 'nginx/1.22.1', 'missing_security_headers': ['Content-Security-Policy', 'X-Frame-Options']}},
                {'port': 443, 'service': 'https', 'version': 'nginx/1.22.1', 'banner': 'nginx/1.22.1', 'is_encrypted': True, 'tls_info': {'supported': True, 'protocol': 'TLSv1.3', 'cipher': 'TLS_AES_256_GCM_SHA384', 'cipher_bits': 256, 'has_pfs': True, 'is_self_signed': True}},
            ],
        },
        {
            'ip': '192.168.10.10', 'hostname': 'ap-floor2.campus.lab', 'mac': '18:e8:29:44:10:a1',
            'vendor': 'Ubiquiti Networks', 'type': 'Wireless Access Point', 'os': 'Embedded Linux',
            'is_gw': False, 'vlan': 'Mgmt VLAN 10', 'rtt': 3.4, 'trust': 'Trusted', 'rand_mac': False,
            'ports': [
                {'port': 22, 'service': 'ssh', 'version': 'OpenSSH_9.8p1', 'banner': 'SSH-2.0-OpenSSH_9.8p1', 'is_encrypted': True},
                {'port': 443, 'service': 'https', 'version': 'UniFi Controller HTTPS', 'banner': 'HTTPS', 'is_encrypted': True, 'tls_info': {'supported': True, 'protocol': 'TLSv1.2', 'cipher': 'ECDHE-RSA-AES128-GCM-SHA256', 'cipher_bits': 128, 'has_pfs': True}},
            ],
        },
        {
            'ip': '192.168.10.22', 'hostname': 'app-srv-01.campus.lab', 'mac': '00:50:56:a1:20:44',
            'vendor': 'VMware Inc.', 'type': 'Linux / Unix Web Server', 'os': 'Linux (Ubuntu 22.04)',
            'is_gw': False, 'vlan': 'Server VLAN 20', 'rtt': 4.8, 'trust': 'Trusted', 'rand_mac': False,
            'ports': [
                {'port': 22, 'service': 'ssh', 'version': 'OpenSSH_8.9p1 Ubuntu', 'banner': 'SSH-2.0-OpenSSH_8.9p1', 'is_encrypted': True},
                {'port': 80, 'service': 'http', 'version': 'Apache/2.4.50 (Unix)', 'banner': 'Apache/2.4.50', 'is_encrypted': False, 'http_info': {'reachable': True, 'is_admin_panel': False, 'title': 'Campus Portal', 'server': 'Apache/2.4.50', 'missing_security_headers': ['Content-Security-Policy', 'X-Content-Type-Options', 'X-Frame-Options']}},
                {'port': 6379, 'service': 'redis', 'version': 'Redis 6.2.6', 'banner': 'Redis (+PONG)', 'is_encrypted': False},
            ],
        },
        {
            'ip': '192.168.10.45', 'hostname': 'win-acct-04.campus.lab', 'mac': '8c:ec:4b:55:19:c2',
            'vendor': 'Dell Inc.', 'type': 'Windows Workstation / Server', 'os': 'Microsoft Windows 11',
            'is_gw': False, 'vlan': 'Corp VLAN 30', 'rtt': 6.2, 'trust': 'Trusted', 'rand_mac': False,
            'ports': [
                {'port': 135, 'service': 'msrpc', 'version': 'Microsoft Windows RPC', 'banner': 'msrpc', 'is_encrypted': False},
                {'port': 445, 'service': 'microsoft-ds', 'version': 'SMBv1/v3 Windows File Sharing', 'banner': 'smbv1', 'is_encrypted': False},
                {'port': 3389, 'service': 'ms-wbt-server', 'version': 'Microsoft Terminal Services', 'banner': 'RDP', 'is_encrypted': False},
            ],
        },
        {
            'ip': '192.168.10.77', 'hostname': 'printer-legacy-3f', 'mac': '28:92:4a:66:02:f9',
            'vendor': 'HP Inc.', 'type': 'Network Printer / MFP', 'os': 'Embedded Firmware / RTOS',
            'is_gw': False, 'vlan': 'Corp VLAN 30', 'rtt': 11.4, 'trust': 'Monitored', 'rand_mac': False,
            'ports': [
                {'port': 21, 'service': 'ftp', 'version': 'vsftpd 2.3.4', 'banner': '220 (vsFTPd 2.3.4)', 'is_encrypted': False},
                {'port': 23, 'service': 'telnet', 'version': 'HP JetDirect Telnetd', 'banner': 'Telnet listener active', 'is_encrypted': False},
                {'port': 80, 'service': 'http', 'version': 'HP HTTP Server', 'banner': 'HP-ChaiSOE', 'is_encrypted': False},
                {'port': 9100, 'service': 'jetdirect', 'version': 'HP JetDirect Raw Print', 'banner': 'jetdirect', 'is_encrypted': False},
            ],
        },
        {
            'ip': '192.168.10.88', 'hostname': 'cam-lobby-01', 'mac': 'c0:56:e3:12:44:8f',
            'vendor': 'Hikvision Digital', 'type': 'IP Camera / Surveillance Node', 'os': 'Embedded Linux',
            'is_gw': False, 'vlan': 'IoT VLAN 40', 'rtt': 14.9, 'trust': 'Flagged', 'rand_mac': False,
            'ports': [
                {'port': 80, 'service': 'http', 'version': 'Hikvision DNVR-Webs', 'banner': 'Hikvision DNVR-Webs', 'is_encrypted': False, 'http_info': {'reachable': True, 'is_admin_panel': True, 'title': 'Hikvision Camera Login', 'server': 'Hikvision-Webs', 'missing_security_headers': ['Content-Security-Policy', 'X-Frame-Options']}},
                {'port': 554, 'service': 'rtsp', 'version': 'Hikvision RTSP Stream', 'banner': 'rtsp', 'is_encrypted': False},
                {'port': 1883, 'service': 'mqtt', 'version': 'Mosquitto MQTT', 'banner': 'mqtt', 'is_encrypted': False},
            ],
        },
        {
            'ip': '192.168.10.104', 'hostname': 'macbook-dev.local', 'mac': 'a4:83:e7:88:12:bb',
            'vendor': 'Apple Inc.', 'type': 'Apple Device', 'os': 'macOS 15',
            'is_gw': False, 'vlan': 'Corp VLAN 30', 'rtt': 5.3, 'trust': 'Trusted', 'rand_mac': False,
            'ports': [],
        },
        {
            'ip': '192.168.10.199', 'hostname': 'rogue-esp32-node', 'mac': 'd8:f1:5b:99:fe:02',
            'vendor': 'Espressif Systems', 'type': 'IoT Smart Device / Sensor', 'os': 'Embedded Firmware / RTOS',
            'is_gw': False, 'vlan': 'Guest / Unknown', 'rtt': 26.8, 'trust': 'Unknown', 'rand_mac': False,
            'ports': [
                {'port': 23, 'service': 'telnet', 'version': 'Open Telnet Shell', 'banner': 'Telnet listener active', 'is_encrypted': False},
                {'port': 80, 'service': 'http', 'version': 'Captive Portal Mock', 'banner': 'microhttp', 'is_encrypted': False},
                {'port': 2375, 'service': 'docker-api', 'version': 'Exposed Debug API', 'banner': 'docker-api', 'is_encrypted': False},
            ],
        },
        {
            'ip': '192.168.10.142', 'hostname': 'android-guest-phone', 'mac': '6e:41:2b:90:15:cc',
            'vendor': 'Randomized / Private MAC (LAA)', 'type': 'Mobile / Private Client', 'os': 'Android',
            'is_gw': False, 'vlan': 'Guest VLAN 50', 'rtt': 18.2, 'trust': 'Unknown', 'rand_mac': True,
            'ports': [],
        },
    ]

    # Seed baseline entries for known hosts so rogue/new device drift works realistically
    for h in lab_hosts:
        if h['trust'] == 'Trusted':
            existing = AssetBaseline.query.filter_by(user_id=user_id, asset_kind='host', identifier=h['mac'].lower()).first()
            if not existing:
                db.session.add(AssetBaseline(
                    user_id=user_id, asset_kind='host', identifier=h['mac'].lower(),
                    ip_address=h['ip'], label=h['hostname'], vendor=h['vendor'],
                    expected_ports_json=json.dumps([p['port'] for p in h['ports']]),
                    trust_state='Trusted', notes='Authorized Campus Lab Asset (Demo)',
                ))
    # Whitelist authorized AP BSSID
    if not AssetBaseline.query.filter_by(user_id=user_id, asset_kind='ap', identifier='18:e8:29:44:10:a1').first():
        db.session.add(AssetBaseline(
            user_id=user_id, asset_kind='ap', identifier='18:e8:29:44:10:a1',
            ip_address='192.168.10.10', label='CampusNet-Corp', vendor='Ubiquiti Networks',
            trust_state='Trusted', notes='Primary Wi-Fi 6 AP (Demo)',
        ))
    db.session.commit()

    device_records = []
    total_ports = crit = high = med = low = kev_total = total_findings = 0

    for h in lab_hosts:
        dev = Device(
            scan_id=scan.id, ip_address=h['ip'], hostname=h['hostname'], mac_address=h['mac'],
            vendor=h['vendor'], device_type=h['type'], os_guess=h['os'], status='online',
            discovery_method='Lab Sim (ARP+TCP+TLS)', is_gateway=h['is_gw'],
            is_randomized_mac=h['rand_mac'], trust_state=h['trust'], vlan_zone=h['vlan'],
            rtt_ms=h['rtt'],
        )
        db.session.add(dev)
        db.session.flush()

        for p in h['ports']:
            total_ports += 1
            db.session.add(Port(
                device_id=dev.id, port_number=p['port'], protocol='tcp',
                service_name=p['service'], service_version=p['version'], banner=p['banner'],
                state='open', is_encrypted=bool(p.get('is_encrypted')),
                tls_json=json.dumps(p['tls_info']) if p.get('tls_info') else None,
                http_headers_json=json.dumps(p['http_info']) if p.get('http_info') else None,
            ))

        rfs = RiskEngine.evaluate_device_risks(h['ports'], os_guess=h['os'], device_type=h['type'])
        for rf in rfs:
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
            db.session.add(Finding(
                device_id=dev.id, severity=rf['severity'], category=rf.get('category', 'Network Exposure'),
                title=rf['title'], description=rf['description'], evidence=rf.get('evidence'),
                remediation=rf['remediation'], remediation_cmd=rf.get('remediation_cmd'),
                cve_reference=rf.get('cve_reference'), cvss_score=rf.get('cvss_score', 0.0),
                epss_score=rf.get('epss_score', 0.0), is_kev=bool(rf.get('is_kev')),
                priority_score=rf.get('priority_score', 0.0), mitre_id=rf.get('mitre_id'),
                nist_control=rf.get('nist_control'), cis_control=rf.get('cis_control'),
                status='Open', fingerprint=f"{h['ip']}:{rf['title']}"[:128],
            ))
        db.session.flush()
        dev.risk_score = RiskEngine.calculate_device_risk_score(dev.findings)
        device_records.append(dev)

    centrality_map = RiskEngine.compute_attack_graph_metrics(device_records)
    for dev in device_records:
        dev.centrality_score = centrality_map.get(dev.id, 0.0)

    # Anomaly detection with simulated prior MAC baseline for ARP spoof demo
    baseline_map = {b.identifier.lower(): b for b in AssetBaseline.query.filter_by(user_id=user_id, asset_kind='host').all()}
    anomalies, ml_scores = score_scan_anomalies(
        device_records, existing_baselines=baseline_map,
        previous_ip_mac={'192.168.10.1': '18:e8:29:44:10:ff'},
    )
    for dev in device_records:
        sv, is_anom = ml_scores.get(dev.id, (0.0, False))
        dev.anomaly_score = sv
        dev.is_anomalous = is_anom

    for ev in anomalies:
        db.session.add(AnomalyEvent(
            user_id=user_id, scan_id=scan.id, event_type=ev['event_type'], severity=ev['severity'],
            title=ev['title'], description=ev['description'], source_ip=ev.get('source_ip'),
            source_mac=ev.get('source_mac'), score=ev.get('score', 0.0),
            evidence_json=ev.get('evidence_json'), remediation=ev.get('remediation'), is_simulation=True,
        ))

    # Add explicit Evil Twin RF alert
    db.session.add(AnomalyEvent(
        user_id=user_id, scan_id=scan.id, event_type='EVIL_TWIN', severity='Critical',
        title="Evil Twin Downgrade AP Broadcasting 'CampusNet-Corp'",
        description="Rogue BSSID d8:f1:5b:99:fe:02 (Espressif Systems) is advertising 'CampusNet-Corp' with OPEN authentication on 2.4 GHz Ch 6 while legitimate Ubiquiti AP uses WPA2-CCMP on 5 GHz Ch 52.",
        source_ip='192.168.10.199', source_mac='d8:f1:5b:99:fe:02', score=0.96,
        evidence_json=json.dumps({'ssid': 'CampusNet-Corp', 'rogue_bssid': 'd8:f1:5b:99:fe:02', 'auth': 'Open'}),
        remediation='Block rogue BSSID, isolate Espressif node on port/MAC filter, and upgrade corporate Wi-Fi to WPA3-SAE + PMF.',
        is_simulation=True,
    ))

    # Seed Campus Demo Wi-Fi Snapshot
    wifi_data = build_demo_wifi_payload()
    iface = wifi_data['interface']
    scores = wifi_data['scores']
    snap = WifiSnapshot(
        user_id=user_id, adapter_name=iface['adapter_name'], adapter_description=iface['adapter_description'],
        connected=True, ssid=iface['ssid'], bssid=iface['bssid'], band=iface['band'], channel=iface['channel'],
        radio_type=iface['radio_type'], authentication=iface['authentication'], cipher=iface['cipher'],
        signal_pct=iface['signal_pct'], rssi_dbm=iface['rssi_dbm'], rx_rate_mbps=iface['rx_rate_mbps'],
        tx_rate_mbps=iface['tx_rate_mbps'], health_score=scores['health_score'], rf_score=scores['rf_score'],
        security_score=scores['security_score'], congestion_score=scores['congestion_score'],
        ux_score=scores['ux_score'], recommended_channel_24=wifi_data['spectrum']['recommended_24'],
        recommended_channel_5=wifi_data['spectrum']['recommended_5'], visible_ap_count=len(wifi_data['networks']),
        issues_count=len(wifi_data['issues']), is_simulation=True,
        networks_json=json.dumps(wifi_data['networks']), diagnostics_json=json.dumps(wifi_data['issues']),
        latency_json=json.dumps(wifi_data['latency']),
    )
    db.session.add(snap)

    scan.total_hosts = len(device_records)
    scan.open_ports_count = total_ports
    scan.findings_count = total_findings
    scan.critical_count = crit
    scan.high_count = high
    scan.medium_count = med
    scan.low_count = low
    scan.kev_count = kev_total
    scan.anomalies_count = len(anomalies) + 1
    scan.overall_risk_score = RiskEngine.calculate_scan_risk_score(device_records)
    scan.health_score = max(0, 100 - scan.overall_risk_score)
    scan.security_grade = grade_from_health(scan.health_score)
    scan.status = 'Completed'
    scan.current_phase = 'Simulation complete'
    scan.completed_at = now - timedelta(seconds=8)
    db.session.commit()

    # Compile PDF + HTML + SARIF reports for showcase
    for fmt in ('pdf', 'html', 'sarif'):
        meta = generate_report_file(scan, reports_dir, fmt, wifi_snapshot=snap)
        db.session.add(Report(
            scan_id=scan.id, filename=meta['filename'], filepath=meta['filepath'],
            report_format=fmt, sha256_checksum=meta['sha256'], file_size_bytes=meta['size'],
        ))
    db.session.commit()
    return {'scan_id': scan.id, 'wifi_snapshot_id': snap.id, 'hosts': len(device_records), 'findings': total_findings}
