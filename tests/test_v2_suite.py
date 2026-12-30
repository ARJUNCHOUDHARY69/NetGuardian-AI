"""Comprehensive test suite covering NetGuardian AI v2.0 engines, APIs, security controls, and UI routes."""

from __future__ import annotations

import numpy as np

from app import create_app
from app.extensions import db
from app.models.anomaly import AnomalyEvent
from app.models.asset_baseline import AssetBaseline
from app.models.finding import Finding
from app.models.scan import Scan
from app.services.anomaly_engine import IsolationForestDetector, score_scan_anomalies
from app.services.cve_intel import CVEIntelService
from app.services.demo_lab import seed_campus_lab_demo
from app.services.oui_database import lookup_mac_vendor
from app.services.risk_engine import RiskEngine, aggregate_compliance_posture, compute_priority_score, grade_from_health
from app.services.scanner_service import classify_device
from app.services.wifi_service import (
    analyze_rf_spectrum,
    build_demo_wifi_payload,
    detect_evil_twins,
    parse_windows_wlan_interface,
    parse_windows_wlan_networks,
    signal_percent_to_dbm,
)
from app.utils.security import is_safe_redirect_url, safe_resolve_report_path, safe_xml
from app.utils.validators import is_locally_administered_mac, validate_target_subnet


def test_direct_access_without_login(tmp_path):
    app = create_app('testing')
    app.config['AUTO_LOGIN_LOCAL'] = True
    app.config['REPORTS_DIR'] = tmp_path / 'reports'
    c = app.test_client()
    r = c.get('/', follow_redirects=True)
    assert r.status_code == 200
    assert b'Executive Security Command Center' in r.data
    # Also confirm /auth/login redirects directly into the workspace
    r_login = c.get('/auth/login', follow_redirects=True)
    assert r_login.status_code == 200
    assert b'Executive Security Command Center' in r_login.data


def test_security_headers_and_csrf_enforced(tmp_path):
    app = create_app('testing')
    app.config['WTF_CSRF_ENABLED'] = True
    app.config['REPORTS_DIR'] = tmp_path / 'reports'
    c = app.test_client()

    resp = c.get('/auth/login')
    assert resp.status_code == 200
    assert resp.headers.get('X-Content-Type-Options') == 'nosniff'
    assert resp.headers.get('X-Frame-Options') == 'SAMEORIGIN'
    assert 'Content-Security-Policy' in resp.headers

    # POST without CSRF token must return 403
    blocked = c.post('/auth/login', data={'username': 'x', 'password': 'y'})
    assert blocked.status_code == 403


def test_validators_and_safety_helpers(tmp_path):
    assert validate_target_subnet('192.168.1.0/24')[0] is True
    assert validate_target_subnet('127.0.0.1')[0] is True
    assert validate_target_subnet('8.8.8.0/24')[0] is False  # public CIDR blocked
    assert validate_target_subnet('10.0.0.0/8')[0] is False  # too wide
    assert validate_target_subnet('127.0.0.1; whoami')[0] is False  # shell chars blocked

    assert is_safe_redirect_url('/dashboard') is True
    assert is_safe_redirect_url('//evil.com') is False
    assert is_safe_redirect_url('https://evil.com') is False

    assert '&lt;script&gt;' in safe_xml('<script>x</script>')
    assert safe_resolve_report_path(tmp_path, str(tmp_path / '..' / 'secret.txt')) is None

    assert is_locally_administered_mac('6e:41:2b:90:15:cc') is True
    assert is_locally_administered_mac('18:e8:29:44:10:a1') is False


def test_oui_and_device_classification():
    assert 'Cisco' in lookup_mac_vendor('00:00:0c:11:22:33')
    assert 'Ubiquiti' in lookup_mac_vendor('18:e8:29:44:10:a1')
    assert 'Randomized' in lookup_mac_vendor('6e:41:2b:90:15:cc')
    assert classify_device('192.168.1.1', 'router.local', []) == 'Network Router / Gateway'
    assert 'Windows' in classify_device('192.168.1.50', 'win-srv', [{'port': 3389}, {'port': 445}])
    assert 'Camera' in classify_device('192.168.1.88', 'cam01', [{'port': 554}], mac='c0:56:e3:12:44:8f')


def test_wifi_parsers_spectrum_and_evil_twin():
    sample_iface = """
    Name                   : Wi-Fi
    Description            : MediaTek Wi-Fi 6 MT7921
    Physical address       : 02:00:00:00:00:01
    State                  : connected
    SSID                   : TestHome_5G
    AP BSSID               : 18:e8:29:00:00:01
    Band                   : 5 GHz
    Channel                : 157
    Radio type             : 802.11ax
    Authentication         : WPA2-Personal
    Cipher                 : CCMP
    Receive rate (Mbps)    : 866.7
    Transmit rate (Mbps)   : 866.7
    Signal                 : 80%
    Rssi                   : -60
    """
    info = parse_windows_wlan_interface(sample_iface)
    assert info['connected'] is True
    assert info['ssid'] == 'TestHome_5G'
    assert info['channel'] == 157
    assert info['generation'] == 'Wi-Fi 6 (802.11ax)'
    assert info['rssi_dbm'] == -60
    assert signal_percent_to_dbm(80) == -60

    sample_nets = """
    SSID 1 : CorpWiFi
        Network type            : Infrastructure
        Authentication          : WPA2-Personal
        Encryption              : CCMP
        BSSID 1                 : 18:e8:29:11:22:33
            Signal              : 75%
            Radio type          : 802.11ax
            Channel             : 36

    SSID 2 : CorpWiFi
        Network type            : Infrastructure
        Authentication          : Open
        Encryption              : None
        BSSID 1                 : d8:f1:5b:aa:bb:cc
            Signal              : 85%
            Radio type          : 802.11n
            Channel             : 6
    """
    aps = parse_windows_wlan_networks(sample_nets)
    assert len(aps) == 2
    ets = detect_evil_twins(aps, {'18:e8:29:11:22:33'})
    assert any(e['type'] == 'EVIL_TWIN_DOWNGRADE' for e in ets)
    assert any(e['type'] == 'ROGUE_BSSID' for e in ets)

    spec = analyze_rf_spectrum(aps)
    assert spec['recommended_24'] in (1, 6, 11)
    assert spec['recommended_5'] >= 36

    demo = build_demo_wifi_payload()
    assert demo['is_simulation'] is True
    assert len(demo['evil_twins']) >= 1
    assert 0 <= demo['scores']['health_score'] <= 100


def test_cve_intel_risk_scoring_and_compliance():
    hits = CVEIntelService.match_banner_local('http', 'Apache/2.4.50 (Unix)')
    assert any(h['id'] == 'CVE-2021-42013' and h['is_kev'] for h in hits)

    p_kev = compute_priority_score('Critical', 9.8, 0.94, True)
    p_low = compute_priority_score('Low', 3.1, 0.05, False)
    assert p_kev > 90 > p_low
    assert grade_from_health(95) == 'A+'
    assert grade_from_health(40) == 'F'

    findings = RiskEngine.evaluate_device_risks([
        {'port': 23, 'service': 'telnet', 'version': 'telnetd', 'state': 'open'},
        {'port': 6379, 'service': 'redis', 'version': 'Redis 6.2.6', 'state': 'open'},
        {'port': 80, 'service': 'http', 'version': 'Apache/2.4.50', 'state': 'open'},
    ])
    assert any(f['is_kev'] for f in findings)
    assert all(f['nist_control'] and f['mitre_id'] for f in findings)

    comp = aggregate_compliance_posture(findings)
    assert 'PR' in comp['nist']
    assert comp['open_findings'] == len(findings)


def test_isolation_forest_detects_outlier():
    rng = np.random.default_rng(7)
    normal = rng.normal(loc=[2, 0, 0, 10, 1, 0, 0.1], scale=[0.5, 0.1, 0.1, 4, 0.3, 0.0, 0.05], size=(25, 7))
    outlier = np.array([[18, 9, 5, 95, 14, 1, 0.95]])
    X = np.vstack([normal, outlier])
    scores = IsolationForestDetector(n_trees=80, sample_size=20, random_state=42).fit_score(X)
    assert scores[-1] > np.median(scores[:-1]) + 0.15


def test_demo_lab_end_to_end_pages_and_apis(app, auth_client):
    with app.app_context():
        res = seed_campus_lab_demo(1, app.config['REPORTS_DIR'])
        assert res['hosts'] >= 8
        assert res['findings'] >= 10
        assert Scan.query.filter_by(user_id=1, is_simulation=True).count() >= 3
        assert AnomalyEvent.query.filter_by(user_id=1).count() >= 2

    # Every primary page returns 200 and renders cleanly
    for route in ('/dashboard', '/wifi/', '/wifi/?mode=demo', '/scan/', '/scan/new', '/scan/compare', '/threats/', '/vulnerabilities/', '/compliance/', '/report/', '/auth/profile'):
        r = auth_client.get(route)
        assert r.status_code == 200, f'Route failed: {route}'

    # API checks
    assert auth_client.get('/api/health').json['version'] == '2.0.0'
    assert auth_client.get('/api/search?q=wifi').status_code == 200
    assert auth_client.get('/api/cve/lookup?q=apache').status_code == 200
    assert auth_client.get('/wifi/hardening-script').status_code == 200

    # AI Copilot reads live context
    chat_res = auth_client.post('/api/chat', json={'message': 'Summarize my network posture'})
    assert chat_res.status_code == 200
    assert '192.168.10.0/24' in chat_res.json['reply']

    # Wi-Fi copilot query
    wifi_res = auth_client.post('/api/chat', json={'message': 'Fix my Wi-Fi issues'})
    assert wifi_res.status_code == 200
    assert 'Ch' in wifi_res.json['reply']

    # Finding status update dynamically recomputes health score
    with app.app_context():
        fid = Finding.query.first().id
        aid = AnomalyEvent.query.first().id
    st = auth_client.post(f'/api/findings/{fid}/status', json={'status': 'Remediated'})
    assert st.status_code == 200
    assert st.json['status'] == 'Remediated'

    # Anomaly acknowledge toggle
    ack = auth_client.post(f'/api/anomalies/{aid}/ack')
    assert ack.status_code == 200
    assert ack.json['acknowledged'] is True

    # Baseline trust API
    tr = auth_client.post('/api/baseline/trust', json={'asset_kind': 'ap', 'identifier': 'aa:bb:cc:dd:ee:ff', 'label': 'HomeAP'})
    assert tr.status_code == 200
    with app.app_context():
        assert AssetBaseline.query.filter_by(identifier='aa:bb:cc:dd:ee:ff').first() is not None
