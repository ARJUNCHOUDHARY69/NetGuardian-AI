"""Tests for the Wi-Fi Security Audit, Driver Capabilities, Saved Profile Hygiene & Improvement Simulator."""

from __future__ import annotations

import os

import pytest

from app.services.wifi_audit_service import (
    _run_safe_cmd,
    build_tailored_wifi_ps1,
    export_wifi_audit_report,
    parse_windows_wlan_drivers,
    parse_windows_wlan_profile_detail,
    parse_windows_wlan_profiles_list,
    run_full_wifi_audit,
)


SAMPLE_DRIVER = """
Interface name: Wi-Fi
    Driver                    : MediaTek Wi-Fi 6 MT7921 Wireless LAN Card
    Vendor                    : MediaTek, Inc.
    Date                      : 19-03-2025
    Version                   : 3.0.1.1335
    Radio types supported     : 802.11b 802.11a 802.11g 802.11n 802.11ac 802.11ax
    FIPS 140 mode supported   : Yes
    802.11w Management Frame Protection supported : Yes
    Hosted network supported  : No
    Authentication and cipher supported in infrastructure mode:
                                Open             None
                                WPA3-Personal    CCMP
                                OWE              CCMP
                                WPA2-Personal    CCMP
    Number of supported bands : 2
                                2.4 GHz [ 0 MHz - 0 MHz]
                                5 GHz [ 0 MHz - 0 MHz]
    IHV service present       : Yes
"""

SAMPLE_PROFILE_LIST = """
Profiles on interface Wi-Fi:
User profiles
-------------
    All User Profile     : Free_Airport_WiFi
    All User Profile     : Home_5G
    All User Profile     : Special <SSID> & Co
"""

SAMPLE_OPEN_PROFILE = """
Profile Free_Airport_WiFi on interface Wi-Fi:
    Control options        :
        Connection mode    : Connect automatically
        Network broadcast  : Connect even if this network is not broadcasting
        AutoSwitch         : Switch to other networks
        MAC Randomization  : Disabled
    SSID name              : "Free_Airport_WiFi"
    Authentication         : Open
    Cipher                 : None
"""


def test_never_allows_key_clear():
    with pytest.raises(ValueError):
        _run_safe_cmd(['netsh', 'wlan', 'show', 'profile', 'name=Home', 'key=clear'])


def test_driver_parser_extracts_security_capabilities():
    d = parse_windows_wlan_drivers(SAMPLE_DRIVER)
    assert d['available'] is True
    assert d['supports_wifi6'] is True
    assert d['supports_wpa3'] is True
    assert d['supports_pmf'] is True
    assert d['supports_owe'] is True
    assert d['supports_fips'] is True
    assert d['version'] == '3.0.1.1335'
    assert d['capability_score'] >= 90
    assert len(d['bands']) == 2


def test_saved_profile_hygiene_flags_open_autoconnect_and_probe_leak():
    names = parse_windows_wlan_profiles_list(SAMPLE_PROFILE_LIST)
    assert len(names) == 3
    assert 'Special <SSID> & Co' in names

    prof = parse_windows_wlan_profile_detail(SAMPLE_OPEN_PROFILE, 'Free_Airport_WiFi')
    assert prof['primary_auth'] == 'Open'
    assert prof['is_auto_connect'] is True
    assert prof['is_probe_leak'] is True
    assert prof['is_rand_disabled'] is True
    assert prof['severity'] == 'Critical'
    assert prof['risk_score'] >= 70
    assert 'delete profile' in prof['fix_cmd']


def test_full_demo_audit_exports_and_ps1(tmp_path):
    audit = run_full_wifi_audit(mode='demo')
    assert audit['is_simulation'] is True
    assert audit['scorecard']['total'] == 10
    assert audit['projected_score'] >= audit['scorecard']['audit_score']
    assert len(audit['improvements']) >= 3

    ps1 = build_tailored_wifi_ps1(audit)
    assert 'key=clear' not in ps1.lower()
    assert '# netsh wlan delete profile' in ps1  # commented out for safety!

    for fmt in ('pdf', 'html', 'json'):
        meta = export_wifi_audit_report(audit, tmp_path, fmt=fmt)
        assert os.path.exists(meta['filepath'])
        assert len(meta['sha256']) == 64
        assert meta['size'] > 300


def test_wifi_audit_routes_and_api(auth_client):
    r_demo = auth_client.get('/wifi/audit?mode=demo&save=1')
    assert r_demo.status_code == 200
    assert b'Improvement Simulator' in r_demo.data
    assert b'Free_Airport_WiFi' in r_demo.data

    r_live = auth_client.get('/wifi/audit')
    assert r_live.status_code == 200
    assert b'10-Control CIS/NIST Matrix' in r_live.data

    api_res = auth_client.post('/api/wifi/audit?mode=demo&latency=0&save=1')
    assert api_res.status_code == 200
    assert api_res.json['scorecard']['total'] == 10
    assert 'snapshot_id' in api_res.json

    script_res = auth_client.get('/wifi/audit/script?mode=demo')
    assert script_res.status_code == 200
    assert b'netsh wlan' in script_res.data
    assert b'key=clear' not in script_res.data.lower()

    pdf_res = auth_client.get('/wifi/audit/export/pdf?mode=demo')
    assert pdf_res.status_code == 200
    assert pdf_res.data[:4] == b'%PDF'
