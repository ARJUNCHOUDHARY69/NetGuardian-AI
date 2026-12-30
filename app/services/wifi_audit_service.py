"""
Comprehensive Wi-Fi Security Audit, Driver Capability Inspector, Saved Profile Hygiene Auditor,
DNS Integrity Checker, Interactive Improvement Simulator & Report Exporter.

STRICT SAFETY GUARANTEE:
- Never passes `key=clear` to `netsh wlan show profile`; Wi-Fi passwords/keys are NEVER read,
  stored, logged, or displayed.
- Never runs shell=True; every subprocess uses explicit argument lists.
- Never mutates system wireless profiles automatically; only outputs commented reviewable scripts.
"""

from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import platform
import re
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reportlab.graphics.charts.barcharts import HorizontalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.services.risk_engine import grade_from_health
from app.services.wifi_service import build_demo_wifi_payload, scan_live_wifi
from app.utils.security import safe_xml

PUBLIC_HINT_KEYWORDS = ('free', 'open', 'public', 'airport', 'hotel', 'cafe', 'coffee', 'guest', 'mall', 'metro', 'rail', 'bus', 'lounge', 'hotspot')


def _run_safe_cmd(cmd: list[str], timeout: int = 8) -> str:
    # Hard guardrail: refuse any attempt to read cleartext Wi-Fi keys.
    if any('key=clear' in str(part).lower() for part in cmd):
        raise ValueError('Safety violation: key=clear is strictly forbidden.')
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='ignore',
            timeout=timeout,
            creationflags=0x08000000 if platform.system() == 'Windows' else 0,
        )
        return res.stdout or ''
    except Exception:
        return ''


def parse_windows_wlan_drivers(output: str) -> dict[str, Any]:
    """Extracts wireless adapter driver security & protocol capabilities from `netsh wlan show drivers`."""
    info: dict[str, Any] = {
        'available': False,
        'driver': 'Unknown Adapter',
        'vendor': 'Unknown',
        'version': 'Unknown',
        'date': 'Unknown',
        'radios': [],
        'bands': [],
        'auth_ciphers': [],
        'supports_wifi6': False,
        'supports_wifi7': False,
        'supports_wpa3': False,
        'supports_owe': False,
        'supports_pmf': False,
        'supports_fips': False,
        'hosted_network': False,
        'capability_score': 0,
    }
    if not output or 'no wireless interface' in output.lower():
        return info

    info['available'] = True
    in_auth_block = False
    in_bands_block = False

    for raw_line in output.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith('authentication and cipher supported'):
            in_auth_block = True
            in_bands_block = False
            continue
        if stripped.lower().startswith('number of supported bands'):
            in_auth_block = False
            in_bands_block = True
            continue
        if stripped.lower().startswith('ihv service present'):
            in_auth_block = False
            in_bands_block = False

        if in_auth_block and ':' not in stripped:
            norm = ' '.join(stripped.split())
            if norm:
                info['auth_ciphers'].append(norm)
            continue
        if in_bands_block and ':' not in stripped:
            if 'ghz' in stripped.lower():
                info['bands'].append(stripped.split('[')[0].strip())
            continue

        if ':' not in stripped:
            continue
        key, val = [p.strip() for p in stripped.split(':', 1)]
        kl = key.lower()
        if kl == 'driver':
            info['driver'] = val
        elif kl == 'vendor':
            info['vendor'] = val
        elif kl == 'version':
            info['version'] = val
        elif kl == 'date':
            info['date'] = val
        elif kl == 'radio types supported':
            info['radios'] = val.split()
        elif kl == 'fips 140 mode supported':
            info['supports_fips'] = val.lower().startswith('yes')
        elif '802.11w' in kl or 'management frame protection' in kl:
            info['supports_pmf'] = val.lower().startswith('yes')
        elif kl == 'hosted network supported':
            info['hosted_network'] = val.lower().startswith('yes')

    radio_joined = ' '.join(info['radios']).lower()
    auth_joined = ' '.join(info['auth_ciphers']).lower()
    info['supports_wifi6'] = '802.11ax' in radio_joined
    info['supports_wifi7'] = '802.11be' in radio_joined
    info['supports_wpa3'] = 'wpa3' in auth_joined
    info['supports_owe'] = 'owe' in auth_joined

    score = 40
    if info['supports_wpa3']:
        score += 20
    if info['supports_pmf']:
        score += 18
    if info['supports_wifi6'] or info['supports_wifi7']:
        score += 10
    if info['supports_owe']:
        score += 6
    if info['supports_fips']:
        score += 6
    info['capability_score'] = min(100, score)
    return info


def parse_windows_wlan_profiles_list(output: str) -> list[str]:
    """Extracts exact saved profile names (preserving inner spaces) from `netsh wlan show profiles`."""
    profiles: list[str] = []
    seen: set[str] = set()
    for raw_line in (output or '').splitlines():
        m = re.match(r'^\s*All User Profile\s*:\s(.*)$', raw_line)
        if not m:
            continue
        # Strip only trailing newline artifacts, keep exact profile name for querying
        name = m.group(1).rstrip('\r\n')
        if name and name not in seen:
            seen.add(name)
            profiles.append(name)
    return profiles


def parse_windows_wlan_profile_detail(output: str, profile_name: str) -> dict[str, Any]:
    """Parses NON-SECRET security attributes of a single saved Wi-Fi profile."""
    auths: list[str] = []
    ciphers: list[str] = []
    connection_mode = 'Unknown'
    broadcast_mode = 'Unknown'
    auto_switch = 'Unknown'
    mac_rand = 'Disabled'
    ssid_name = profile_name.strip()

    for raw_line in (output or '').splitlines():
        line = raw_line.strip()
        if ':' not in line:
            continue
        key, val = [p.strip() for p in line.split(':', 1)]
        kl = key.lower()
        if kl == 'connection mode':
            connection_mode = val
        elif kl == 'network broadcast':
            broadcast_mode = val
        elif kl == 'autoswitch':
            auto_switch = val
        elif kl == 'mac randomization':
            mac_rand = val
        elif kl == 'ssid name':
            ssid_name = val.strip('"') or ssid_name
        elif kl == 'authentication':
            if val and val not in auths:
                auths.append(val)
        elif kl == 'cipher':
            if val and val not in ciphers:
                ciphers.append(val)

    # Pick strongest advertised auth mode
    auth_up = ' '.join(auths).upper()
    if 'WPA3' in auth_up:
        primary_auth = 'WPA3-Personal' if 'PERSONAL' in auth_up else 'WPA3-Enterprise'
    elif 'WPA2' in auth_up:
        primary_auth = 'WPA2-Enterprise' if 'ENTERPRISE' in auth_up else 'WPA2-Personal'
    elif 'OWE' in auth_up:
        primary_auth = 'OWE (Enhanced Open)'
    elif 'WPA-' in auth_up or 'WPA ' in auth_up:
        primary_auth = 'WPA (Legacy)'
    elif 'OPEN' in auth_up:
        primary_auth = 'Open'
    else:
        primary_auth = auths[0] if auths else 'Unknown'

    # Assess security risk findings strictly from metadata
    issues: list[str] = []
    risk = 0
    is_auto = 'automatically' in connection_mode.lower()
    is_probe_leak = 'even if' in broadcast_mode.lower()
    is_rand_off = 'disabled' in mac_rand.lower() or mac_rand.lower() in ('unknown', 'no')
    is_auto_switch = 'switch to other' in auto_switch.lower() and 'do not' not in auto_switch.lower()
    is_public_name = any(kw in ssid_name.lower() for kw in PUBLIC_HINT_KEYWORDS)
    cipher_up = ' '.join(ciphers).upper()

    if primary_auth == 'Open':
        risk += 55
        issues.append('Open unencrypted profile (traffic sniffing & Evil Twin risk)')
        if is_auto:
            risk += 25
            issues.append('Auto-connect enabled on Open network (critical KARMA/Evil Twin risk)')
    elif 'WEP' in cipher_up or 'WPA (Legacy)' in primary_auth:
        risk += 45
        issues.append('Deprecated WEP/WPA1 encryption supported')
    elif 'TKIP' in cipher_up and 'CCMP' not in cipher_up and 'GCMP' not in cipher_up:
        risk += 35
        issues.append('TKIP-only cipher (vulnerable to recovery attacks)')
    elif primary_auth == 'WPA2-Personal':
        risk += 12
        if is_public_name and is_auto:
            risk += 18
            issues.append('Public/shared-sounding SSID set to Auto-Connect')

    if is_probe_leak:
        risk += 22
        issues.append('Hidden-network probe leak ("Connect even if not broadcasting")')
    if is_rand_off:
        risk += 12
        issues.append('MAC Randomization disabled (allows cross-location device tracking)')
    if is_auto_switch:
        risk += 6
        issues.append('AutoSwitch enabled (may roam silently to weaker AP)')

    risk = min(100, risk)
    severity = 'Critical' if risk >= 65 else ('High' if risk >= 40 else ('Medium' if risk >= 20 else 'Low'))

    safe_name = profile_name.replace('"', '')
    cmd_hint = ''
    if primary_auth == 'Open' or risk >= 45:
        cmd_hint = f'netsh wlan delete profile name="{safe_name}"'
    elif is_probe_leak:
        cmd_hint = f'netsh wlan set profileparameter name="{safe_name}" nonBroadcast=no'
    elif is_rand_off:
        cmd_hint = f'netsh wlan set profileparameter name="{safe_name}" randomMacState=enable'
    elif is_auto and is_public_name:
        cmd_hint = f'netsh wlan set profileparameter name="{safe_name}" connectionmode=manual'

    return {
        'name': profile_name,
        'ssid': ssid_name,
        'primary_auth': primary_auth,
        'auth_modes': auths,
        'ciphers': ciphers,
        'connection_mode': connection_mode,
        'is_auto_connect': is_auto,
        'broadcast_mode': broadcast_mode,
        'is_probe_leak': is_probe_leak,
        'mac_randomization': mac_rand,
        'is_rand_disabled': is_rand_off,
        'auto_switch': auto_switch,
        'risk_score': risk,
        'severity': severity,
        'issues': issues,
        'fix_cmd': cmd_hint,
    }


def audit_saved_profiles_live(max_profiles: int = 25) -> list[dict[str, Any]]:
    """Audits saved Windows Wi-Fi profiles strictly read-only without reading keys."""
    if platform.system() != 'Windows':
        return []
    list_out = _run_safe_cmd(['netsh', 'wlan', 'show', 'profiles'])
    names = parse_windows_wlan_profiles_list(list_out)[:max_profiles]
    results: list[dict[str, Any]] = []
    for name in names:
        detail_out = _run_safe_cmd(['netsh', 'wlan', 'show', 'profile', f'name={name}'])
        if detail_out:
            results.append(parse_windows_wlan_profile_detail(detail_out, name))
    results.sort(key=lambda p: (-p['risk_score'], p['name'].lower()))
    return results


def audit_wlan_driver_live() -> dict[str, Any]:
    if platform.system() != 'Windows':
        return parse_windows_wlan_drivers('')
    out = _run_safe_cmd(['netsh', 'wlan', 'show', 'drivers'])
    return parse_windows_wlan_drivers(out)


def check_dns_integrity(domain: str = 'example.com') -> dict[str, Any]:
    """Checks whether public test domain resolves to valid global IP (detects hijacking/captive portal)."""
    try:
        resolved = socket.gethostbyname_ex(domain)[2]
        suspicious = []
        for ip_s in resolved:
            ip = ipaddress.ip_address(ip_s)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                suspicious.append(ip_s)
        return {
            'domain': domain,
            'resolved_ips': resolved[:6],
            'reachable': True,
            'hijack_suspected': bool(suspicious),
            'suspicious_ips': suspicious,
            'status': 'Fail' if suspicious else 'Pass',
            'note': (
                f'Public domain resolved to private/bogon address(es): {", ".join(suspicious)} — possible DNS hijacking or captive portal.'
                if suspicious else f'Clean public resolution ({", ".join(resolved[:2])}). No bogon/RFC1918 hijack detected.'
            ),
        }
    except OSError as exc:
        return {
            'domain': domain,
            'resolved_ips': [],
            'reachable': False,
            'hijack_suspected': False,
            'suspicious_ips': [],
            'status': 'Warn',
            'note': f'DNS check unreachable ({str(exc)[:80]}). Verify internet connectivity.',
        }


def build_audit_scorecard(
    wifi_data: dict[str, Any],
    driver: dict[str, Any],
    profiles: list[dict[str, Any]],
    dns_check: dict[str, Any],
) -> dict[str, Any]:
    """Builds a 10-control CIS/NIST Pass/Warn/Fail Wi-Fi Security Audit Benchmark Matrix."""
    iface = wifi_data.get('interface', {})
    spec = wifi_data.get('spectrum', {})
    auth = (iface.get('authentication') or '').upper()
    cipher = (iface.get('cipher') or '').upper()
    rssi = iface.get('rssi_dbm')
    band = iface.get('band') or ''
    ch = iface.get('channel')
    ets = wifi_data.get('evil_twins') or []
    arps = wifi_data.get('arp_conflicts') or []
    dns_servers = wifi_data.get('dns_servers') or []

    risky_profiles = [p for p in profiles if p['risk_score'] >= 40]
    probe_leaks = [p for p in profiles if p.get('is_probe_leak')]
    rand_off_count = sum(1 for p in profiles if p.get('is_rand_disabled'))

    controls: list[dict[str, Any]] = []

    def add(code: str, title: str, status: str, observed: str, target: str, control_ref: str, fix: str) -> None:
        controls.append({
            'code': code, 'title': title, 'status': status,
            'observed': observed, 'target': target, 'ref': control_ref, 'fix': fix,
        })

    # 1. Authentication
    if 'WPA3' in auth or 'SAE' in auth:
        add('WF-01', 'Wireless Authentication Standard', 'Pass', auth, 'WPA3-Personal/Enterprise (SAE)', 'CIS v8 12.6', 'Maintain WPA3-SAE with PMF enabled.')
    elif 'WPA2' in auth:
        add('WF-01', 'Wireless Authentication Standard', 'Warn', auth, 'WPA3-SAE / Transition', 'CIS v8 12.6', 'Upgrade AP security mode to WPA3-Personal (or WPA2/WPA3 Transition) with 802.11w PMF.')
    else:
        add('WF-01', 'Wireless Authentication Standard', 'Fail', auth or 'Open/None', 'WPA3-SAE or WPA2-AES', 'CIS v8 12.6', 'Enable WPA3-SAE (or WPA2-PSK AES minimum) immediately and disable WPS.')

    # 2. Cipher Suite
    if 'GCMP' in cipher or 'CCMP' in cipher or 'AES' in cipher:
        add('WF-02', 'Encryption Cipher Integrity', 'Pass', cipher, 'AES-CCMP / GCMP-256', 'NIST PR.DS-2', 'Strong AEAD cipher active.')
    else:
        add('WF-02', 'Encryption Cipher Integrity', 'Fail', cipher or 'None/TKIP', 'AES-CCMP / GCMP-256', 'NIST PR.DS-2', 'Disable WEP and TKIP on the router; force AES-CCMP or GCMP-256 only.')

    # 3. RF Signal
    if rssi is not None and rssi >= -67:
        add('WF-03', 'RF Signal Strength (RSSI)', 'Pass', f'{rssi} dBm ({iface.get("signal_pct")}%)', '>= -67 dBm', 'Ekahau VoIP/4K', 'Signal margin healthy for low-jitter real-time traffic.')
    elif rssi is not None and rssi >= -75:
        add('WF-03', 'RF Signal Strength (RSSI)', 'Warn', f'{rssi} dBm ({iface.get("signal_pct")}%)', '>= -67 dBm', 'Ekahau VoIP/4K', 'Move closer to AP or add a wired-backhaul Mesh AP to eliminate edge retries.')
    else:
        add('WF-03', 'RF Signal Strength (RSSI)', 'Fail', f'{rssi} dBm' if rssi is not None else 'Disconnected', '>= -67 dBm', 'Ekahau VoIP/4K', 'Reposition router centrally or inspect Floor-Plan RF Heatmap for dead zones.')

    # 4. Band Selection
    if band in ('5 GHz', '6 GHz'):
        add('WF-04', 'Spectrum Band Utilization', 'Pass', band, '5 GHz / 6 GHz', 'NIST PR.IR-4', 'Optimal wide-channel band active.')
    else:
        add('WF-04', 'Spectrum Band Utilization', 'Warn', band or 'Unknown', '5 GHz / 6 GHz', 'NIST PR.IR-4', 'Switch capable clients to 5 GHz / 6 GHz SSID for lower interference.')

    # 5. DFS Channel Check
    dfs_used = spec.get('dfs_channels_in_use') or []
    is_curr_dfs = ch in dfs_used
    if not is_curr_dfs and (spec.get('max_interference_24', 0) < 2.2):
        add('WF-05', 'Channel Stability & Interference', 'Pass', f'Ch {ch or "-"} (Non-DFS)', f'2.4G Ch {spec.get("recommended_24")} / 5G Ch {spec.get("recommended_5")}', 'NIST PR.IR-4', 'Low contention and no DFS radar interruption risk.')
    else:
        add('WF-05', 'Channel Stability & Interference', 'Warn', f'Ch {ch or "-"}' + (' (DFS Radar)' if is_curr_dfs else ' (Congested 2.4G)'), f'2.4G Ch {spec.get("recommended_24")} / 5G Ch {spec.get("recommended_5")}', 'NIST PR.IR-4', f'Move 5 GHz AP to non-DFS Channel {spec.get("recommended_5")} and lock 2.4 GHz to Channel {spec.get("recommended_24")} (20 MHz).')

    # 6. Evil Twin / Rogue AP
    if not ets:
        add('WF-06', 'Evil Twin & Rogue BSSID Check', 'Pass', '0 alerts', 'No mixed-auth / rogue BSSID', 'CIS v8 13.1', 'Trust your authorized AP BSSIDs to maintain continuous baseline alerts.')
    else:
        add('WF-06', 'Evil Twin & Rogue BSSID Check', 'Fail', f'{len(ets)} alert(s): {ets[0]["ssid"]}', 'No rogue BSSID', 'CIS v8 13.1', 'Disconnect clients from rogue BSSID immediately and enforce WPA3-SAE + PMF.')

    # 7. ARP / Layer-2 Integrity
    if not arps:
        add('WF-07', 'Layer-2 ARP / Gateway Integrity', 'Pass', 'No conflicts', 'Unique IP-to-MAC bindings', 'CIS v8 13.3', 'Enable Dynamic ARP Inspection (DAI) on managed switches where available.')
    else:
        add('WF-07', 'Layer-2 ARP / Gateway Integrity', 'Fail', f'{len(arps)} ARP conflict(s)', 'Unique IP-to-MAC bindings', 'CIS v8 13.3', 'Inspect `arp -a` and isolate any rogue host spoofing the gateway MAC.')

    # 8. Saved Profile Hygiene
    if not profiles:
        add('WF-08', 'Saved Wi-Fi Profile Hygiene', 'Warn', 'No profiles enumerated', 'No open/legacy/probe-leak profiles', 'CIS v8 4.1', 'Run on Windows host with wireless adapter to audit stored profiles.')
    elif risky_profiles or probe_leaks:
        add('WF-08', 'Saved Wi-Fi Profile Hygiene', 'Fail', f'{len(risky_profiles)} risky / {len(probe_leaks)} probe-leak', '0 open/legacy/probe-leak', 'CIS v8 4.1', 'Remove unused open/legacy profiles and disable non-broadcast auto-connect.')
    elif rand_off_count > 0:
        add('WF-08', 'Saved Wi-Fi Profile Hygiene', 'Warn', f'{rand_off_count}/{len(profiles)} MAC rand. off', 'Randomization ON for public SSIDs', 'NIST PR.DS-2', 'Enable Wi-Fi MAC Randomization on untrusted/travel profiles.')
    else:
        add('WF-08', 'Saved Wi-Fi Profile Hygiene', 'Pass', f'{len(profiles)} clean profiles', 'No risky saved profiles', 'CIS v8 4.1', 'Continue pruning stale travel/public SSIDs periodically.')

    # 9. Driver WPA3 + PMF Hardware Capability
    if driver.get('supports_wpa3') and driver.get('supports_pmf'):
        add('WF-09', 'Hardware WPA3 & PMF (802.11w)', 'Pass', f'WPA3 + PMF OK ({driver.get("version")})', 'WPA3 & 802.11w supported', 'NIST ID.AM-1', 'Adapter ready for modern WPA3 + Protected Management Frames.')
    elif driver.get('available'):
        add('WF-09', 'Hardware WPA3 & PMF (802.11w)', 'Warn', f'WPA3:{driver.get("supports_wpa3")} PMF:{driver.get("supports_pmf")}', 'WPA3 & 802.11w supported', 'NIST ID.AM-1', 'Update wireless driver or upgrade adapter to gain WPA3-SAE & 802.11w protection.')
    else:
        add('WF-09', 'Hardware WPA3 & PMF (802.11w)', 'Warn', 'Driver info unavailable', 'WPA3 & 802.11w supported', 'NIST ID.AM-1', 'Inspect hardware capabilities via `netsh wlan show drivers`.')

    # 10. DNS Privacy & Hijack Integrity
    primary_dns = dns_servers[0] if dns_servers else ''
    uses_trusted_doh = primary_dns in ('1.1.1.1', '1.0.0.1', '9.9.9.9', '149.112.112.112', '8.8.8.8', '8.8.4.4')
    if dns_check.get('hijack_suspected'):
        add('WF-10', 'DNS Integrity & Encrypted DoH', 'Fail', dns_check['note'][:70], 'Public IP + DoH resolver', 'CIS v8 9.2', 'Switch DNS immediately to Quad9 (9.9.9.9) or Cloudflare (1.1.1.1) with DoH.')
    elif uses_trusted_doh:
        add('WF-10', 'DNS Integrity & Encrypted DoH', 'Pass', f'Resolver {primary_dns} (Clean)', 'Encrypted DoH resolver', 'CIS v8 9.2', 'Verify DNS-over-HTTPS is set to Encrypted Only in OS settings.')
    else:
        add('WF-10', 'DNS Integrity & Encrypted DoH', 'Warn', f'Plaintext/ISP DNS ({primary_dns or "Auto"})', 'DoH (1.1.1.1 / 9.9.9.9)', 'CIS v8 9.2', 'Enable encrypted DNS-over-HTTPS (Quad9 9.9.9.9 blocks malware domains).')

    passed = sum(1 for c in controls if c['status'] == 'Pass')
    warned = sum(1 for c in controls if c['status'] == 'Warn')
    failed = sum(1 for c in controls if c['status'] == 'Fail')
    score = int(round((passed * 100 + warned * 58 + failed * 12) / max(1, len(controls))))

    return {
        'controls': controls,
        'passed': passed,
        'warned': warned,
        'failed': failed,
        'total': len(controls),
        'audit_score': score,
        'grade': grade_from_health(score),
    }


def build_improvement_plan(
    wifi_data: dict[str, Any],
    driver: dict[str, Any],
    profiles: list[dict[str, Any]],
    scorecard: dict[str, Any],
) -> list[dict[str, Any]]:
    """Builds ranked interactive improvement actions with live projected score deltas."""
    actions: list[dict[str, Any]] = []
    controls_by_code = {c['code']: c for c in scorecard['controls']}
    spec = wifi_data.get('spectrum', {})

    if controls_by_code.get('WF-01', {}).get('status') in ('Fail', 'Warn'):
        is_fail = controls_by_code['WF-01']['status'] == 'Fail'
        actions.append({
            'id': 'imp-wpa3',
            'title': 'Enforce WPA3-SAE + 802.11w PMF (Disable WPS)',
            'target': 'Router / AP',
            'effort': 'Low (2 min)',
            'delta_points': 18 if is_fail else 9,
            'impact': 'Blocks offline dictionary cracking & deauthentication DoS floods.',
            'cmd': 'Router Admin -> Wireless Security -> WPA3-Personal (or WPA2/WPA3 Mixed) | PMF: Required | WPS: OFF',
        })
    if controls_by_code.get('WF-06', {}).get('status') == 'Fail':
        actions.append({
            'id': 'imp-eviltwin',
            'title': 'Isolate Rogue BSSID & Whitelist Authorized APs',
            'target': 'Network / NAC',
            'effort': 'Low (3 min)',
            'delta_points': 14,
            'impact': 'Stops Man-in-the-Middle Evil Twin downgrade interception.',
            'cmd': 'Wi-Fi Cloud Studio -> AP Inventory -> Trust Authorized BSSID(s) & block rogue MAC on router',
        })
    if controls_by_code.get('WF-07', {}).get('status') == 'Fail':
        actions.append({
            'id': 'imp-arp',
            'title': 'Mitigate Gateway ARP Conflict / Enable DAI',
            'target': 'LAN / Switch',
            'effort': 'Medium',
            'delta_points': 10,
            'impact': 'Prevents local ARP cache poisoning against the default gateway.',
            'cmd': 'arp -a  # Confirm gateway MAC matches router label; enable Dynamic ARP Inspection (DAI)',
        })
    if controls_by_code.get('WF-08', {}).get('status') in ('Fail', 'Warn'):
        risky_n = sum(1 for p in profiles if p['risk_score'] >= 40)
        rand_n = sum(1 for p in profiles if p.get('is_rand_disabled'))
        actions.append({
            'id': 'imp-profiles',
            'title': f'Harden Saved Wi-Fi Profiles ({risky_n} risky, {rand_n} MAC rand. off)',
            'target': 'Windows OS',
            'effort': 'Low (1 min)',
            'delta_points': 11 if risky_n else 5,
            'impact': 'Prevents silent auto-join to Open/KARMA hotspots and cross-location MAC tracking.',
            'cmd': 'Download Tailored .ps1 Audit Script below to review safe netsh profileparameter commands',
        })
    if controls_by_code.get('WF-05', {}).get('status') == 'Warn':
        actions.append({
            'id': 'imp-channels',
            'title': f'Switch to Optimal Non-DFS Channels (2.4G Ch {spec.get("recommended_24")} | 5G Ch {spec.get("recommended_5")})',
            'target': 'Router / AP',
            'effort': 'Low (2 min)',
            'delta_points': 7,
            'impact': 'Eliminates co-channel overlap and unexpected DFS radar disconnects.',
            'cmd': f'Router -> 2.4 GHz: Ch {spec.get("recommended_24")} (20 MHz) | 5 GHz: Ch {spec.get("recommended_5")} (40/80 MHz)',
        })
    if controls_by_code.get('WF-03', {}).get('status') in ('Fail', 'Warn'):
        actions.append({
            'id': 'imp-rssi',
            'title': 'Improve AP Placement / Add Wired Mesh Node',
            'target': 'Physical RF',
            'effort': 'Medium',
            'delta_points': 7 if controls_by_code['WF-03']['status'] == 'Fail' else 4,
            'impact': 'Raises edge RSSI above -67 dBm to eliminate jitter and retransmissions.',
            'cmd': 'Open Wi-Fi Cloud Studio -> Floor-Plan Heatmap -> Toggle 2nd Mesh AP to verify dead-zone fix',
        })
    if controls_by_code.get('WF-10', {}).get('status') in ('Fail', 'Warn'):
        actions.append({
            'id': 'imp-doh',
            'title': 'Enable Encrypted DNS-over-HTTPS (Quad9 9.9.9.9 / Cloudflare 1.1.1.1)',
            'target': 'Windows / Router',
            'effort': 'Low (1 min)',
            'delta_points': 6 if controls_by_code['WF-10']['status'] == 'Fail' else 4,
            'impact': 'Encrypts DNS lookups and blocks known phishing/malware domains.',
            'cmd': 'Windows Settings -> Network -> Wi-Fi -> DNS: 9.9.9.9 (DNS over HTTPS: On)',
        })
    if controls_by_code.get('WF-04', {}).get('status') == 'Warn':
        actions.append({
            'id': 'imp-band',
            'title': 'Prefer 5 GHz / 6 GHz SSID for Workstations',
            'target': 'Client / Router',
            'effort': 'Low',
            'delta_points': 4,
            'impact': 'Moves traffic away from noisy Bluetooth/microwave 2.4 GHz spectrum.',
            'cmd': 'Disable Auto-Connect on *_2.4G profile if *_5G covers your workspace.',
        })

    actions.sort(key=lambda a: -a['delta_points'])
    return actions


def build_tailored_wifi_ps1(audit: dict[str, Any]) -> str:
    """Generates a safe commented PowerShell remediation script tailored to actual audited profiles."""
    ts = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    iface = audit['wifi']['interface']
    spec = audit['wifi']['spectrum']
    lines = [
        '<#',
        '.SYNOPSIS',
        '    NetGuardian AI v2.0 - Tailored Wi-Fi Security Audit & Hardening Script',
        f'    SSID: {iface.get("ssid") or "N/A"} | Audit Score: {audit["scorecard"]["audit_score"]}/100 ({audit["scorecard"]["grade"]})',
        f'    Generated: {ts}',
        '    SAFETY: Mutating commands are prefixed with # — review and uncomment intentionally!',
        '#>',
        '',
        'Write-Host "=== NetGuardian AI Wi-Fi Security Audit ===" -ForegroundColor Cyan',
        'netsh wlan show interfaces',
        'netsh wlan show drivers | Select-String -Pattern "Driver|Version|Date|WPA3|802.11w|Radio"',
        '',
        f'# Optimal Channel Plan -> 2.4 GHz: Ch {spec.get("recommended_24")} (20 MHz) | 5 GHz: Ch {spec.get("recommended_5")} (non-DFS)',
        '# Recommended DNS-over-HTTPS -> 9.9.9.9 (Quad9) or 1.1.1.1 (Cloudflare)',
        '',
        '# --- Saved Profile Hygiene Fixes (UNCOMMENT ONLY WHAT YOU WANT TO APPLY) ---',
    ]
    for prof in audit.get('profiles', []):
        if prof.get('fix_cmd'):
            issues_str = '; '.join(prof.get('issues', []))[:110]
            lines.append(f'# [{prof["severity"]}] {prof["name"]}: {issues_str}')
            lines.append(f'# {prof["fix_cmd"]}')
    lines += [
        '',
        '# --- Flush DNS Cache ---',
        '# Clear-DnsClientCache',
        'Write-Host "=== Review Complete ===" -ForegroundColor Green',
    ]
    return '\n'.join(lines) + '\n'


def build_demo_audit_extras() -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    """Realistic Campus RF Lab simulation driver + risky saved profiles + DNS check."""
    driver = {
        'available': True,
        'driver': 'MediaTek Wi-Fi 6 MT7921 Wireless LAN Card',
        'vendor': 'MediaTek, Inc.',
        'version': '3.0.1.1335',
        'date': '19-03-2025',
        'radios': ['802.11b', '802.11a', '802.11g', '802.11n', '802.11ac', '802.11ax'],
        'bands': ['2.4 GHz', '5 GHz'],
        'auth_ciphers': ['WPA3-Personal CCMP', 'WPA3-Enterprise CCMP', 'OWE CCMP', 'WPA2-Personal CCMP', 'WPA2-Enterprise CCMP'],
        'supports_wifi6': True,
        'supports_wifi7': False,
        'supports_wpa3': True,
        'supports_owe': True,
        'supports_pmf': True,
        'supports_fips': True,
        'hosted_network': False,
        'capability_score': 94,
    }
    profiles = [
        {
            'name': 'Free_Airport_WiFi', 'ssid': 'Free_Airport_WiFi', 'primary_auth': 'Open',
            'auth_modes': ['Open'], 'ciphers': ['None'], 'connection_mode': 'Connect automatically',
            'is_auto_connect': True, 'broadcast_mode': 'Connect only if this network is broadcasting',
            'is_probe_leak': False, 'mac_randomization': 'Disabled', 'is_rand_disabled': True,
            'auto_switch': 'Do not switch', 'risk_score': 92, 'severity': 'Critical',
            'issues': ['Open unencrypted profile', 'Auto-connect enabled on Open network (Evil Twin risk)', 'MAC Randomization disabled'],
            'fix_cmd': 'netsh wlan delete profile name="Free_Airport_WiFi"',
        },
        {
            'name': 'Old_Hostel_Router', 'ssid': 'Old_Hostel_Router', 'primary_auth': 'WPA (Legacy)',
            'auth_modes': ['WPA-Personal'], 'ciphers': ['TKIP'], 'connection_mode': 'Connect automatically',
            'is_auto_connect': True, 'broadcast_mode': 'Connect even if this network is not broadcasting',
            'is_probe_leak': True, 'mac_randomization': 'Disabled', 'is_rand_disabled': True,
            'auto_switch': 'Do not switch', 'risk_score': 79, 'severity': 'Critical',
            'issues': ['Deprecated WEP/WPA1 encryption supported', 'Hidden-network probe leak', 'MAC Randomization disabled'],
            'fix_cmd': 'netsh wlan delete profile name="Old_Hostel_Router"',
        },
        {
            'name': 'Cafe_Guest_Hotspot', 'ssid': 'Cafe_Guest_Hotspot', 'primary_auth': 'WPA2-Personal',
            'auth_modes': ['WPA2-Personal'], 'ciphers': ['CCMP'], 'connection_mode': 'Connect automatically',
            'is_auto_connect': True, 'broadcast_mode': 'Connect only if this network is broadcasting',
            'is_probe_leak': False, 'mac_randomization': 'Disabled', 'is_rand_disabled': True,
            'auto_switch': 'Do not switch', 'risk_score': 42, 'severity': 'High',
            'issues': ['Public/shared-sounding SSID set to Auto-Connect', 'MAC Randomization disabled'],
            'fix_cmd': 'netsh wlan set profileparameter name="Cafe_Guest_Hotspot" connectionmode=manual',
        },
        {
            'name': 'CampusNet-Corp', 'ssid': 'CampusNet-Corp', 'primary_auth': 'WPA3-Personal',
            'auth_modes': ['WPA3-Personal', 'WPA2-Personal'], 'ciphers': ['GCMP-256', 'CCMP'],
            'connection_mode': 'Connect automatically', 'is_auto_connect': True,
            'broadcast_mode': 'Connect only if this network is broadcasting', 'is_probe_leak': False,
            'mac_randomization': 'Disabled', 'is_rand_disabled': True, 'auto_switch': 'Do not switch',
            'risk_score': 12, 'severity': 'Low',
            'issues': ['MAC Randomization disabled'],
            'fix_cmd': 'netsh wlan set profileparameter name="CampusNet-Corp" randomMacState=enable',
        },
    ]
    dns_check = {
        'domain': 'example.com', 'resolved_ips': ['93.184.216.34'], 'reachable': True,
        'hijack_suspected': False, 'suspicious_ips': [], 'status': 'Pass',
        'note': 'Clean public resolution (93.184.216.34). Note: local gateway DNS lacks DoH encryption.',
    }
    return driver, profiles, dns_check


def run_full_wifi_audit(
    whitelisted_bssids: set[str] | None = None,
    mode: str = 'live',
    run_latency: bool = False,
) -> dict[str, Any]:
    """Executes the complete Wi-Fi Security Audit & Improvement analysis pipeline."""
    if mode == 'demo':
        wifi_data = build_demo_wifi_payload()
        driver, profiles, dns_check = build_demo_audit_extras()
    else:
        wifi_data = scan_live_wifi(run_latency=run_latency, whitelisted_bssids=whitelisted_bssids)
        driver = audit_wlan_driver_live()
        profiles = audit_saved_profiles_live()
        dns_check = check_dns_integrity()

    scorecard = build_audit_scorecard(wifi_data, driver, profiles, dns_check)
    improvements = build_improvement_plan(wifi_data, driver, profiles, scorecard)
    projected_score = min(100, scorecard['audit_score'] + sum(a['delta_points'] for a in improvements))

    return {
        'is_simulation': mode == 'demo',
        'audited_at': datetime.now(timezone.utc).isoformat(),
        'wifi': wifi_data,
        'driver': driver,
        'profiles': profiles,
        'profiles_flagged': sum(1 for p in profiles if p['risk_score'] >= 40),
        'profiles_probe_leak': sum(1 for p in profiles if p.get('is_probe_leak')),
        'profiles_mac_rand_off': sum(1 for p in profiles if p.get('is_rand_disabled')),
        'dns_check': dns_check,
        'scorecard': scorecard,
        'improvements': improvements,
        'projected_score': projected_score,
        'projected_grade': grade_from_health(projected_score),
    }


def export_wifi_audit_report(audit: dict[str, Any], reports_dir: Path | str, fmt: str = 'pdf') -> dict[str, Any]:
    """Exports Wi-Fi Security Audit report in PDF (vector chart), HTML, or JSON with SHA-256."""
    fmt = fmt.lower().strip()
    if fmt not in ('pdf', 'html', 'json'):
        raise ValueError(f'Unsupported Wi-Fi report format: {fmt}')
    out_dir = Path(reports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
    filename = f'netguardian_wifi_audit_{ts}.{fmt}'
    filepath = out_dir / filename

    if fmt == 'json':
        filepath.write_text(json.dumps(audit, indent=2), encoding='utf-8')
    elif fmt == 'html':
        filepath.write_text(_build_wifi_html(audit), encoding='utf-8')
    else:
        _build_wifi_pdf(audit, filepath)

    h = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return {'filename': filename, 'filepath': str(filepath), 'sha256': h.hexdigest(), 'size': filepath.stat().st_size, 'format': fmt}


def _build_wifi_pdf(audit: dict[str, Any], out_path: Path) -> None:
    doc = SimpleDocTemplate(str(out_path), pagesize=letter, leftMargin=0.55 * inch, rightMargin=0.55 * inch, topMargin=0.5 * inch, bottomMargin=0.5 * inch)
    styles = getSampleStyleSheet()
    brand = ParagraphStyle('B', fontName='Helvetica-Bold', fontSize=10.5, textColor=colors.HexColor('#0284c7'), spaceAfter=3)
    title = ParagraphStyle('T', fontName='Helvetica-Bold', fontSize=22, leading=26, textColor=colors.HexColor('#0f172a'), spaceAfter=6)
    h2 = ParagraphStyle('H2', fontName='Helvetica-Bold', fontSize=12.5, textColor=colors.HexColor('#0f172a'), spaceBefore=12, spaceAfter=5)
    body = ParagraphStyle('BD', fontName='Helvetica', fontSize=8.5, leading=11.5, textColor=colors.HexColor('#334155'))
    th = ParagraphStyle('TH', fontName='Helvetica-Bold', fontSize=7.5, textColor=colors.white)
    td = ParagraphStyle('TD', fontName='Helvetica', fontSize=7.2, leading=9.5, textColor=colors.HexColor('#1e293b'))

    sc = audit['scorecard']
    iface = audit['wifi']['interface']
    story: list[Any] = [
        Paragraph('NETGUARDIAN AI v2.0 &bull; CLOUD WI-FI SECURITY AUDIT', brand),
        Paragraph(f'Wi-Fi Audit Report: {safe_xml(iface.get("ssid") or "Wireless Interface")}', title),
        Paragraph(f'Generated {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")} &bull; {"[CAMPUS RF LAB SIMULATION]" if audit["is_simulation"] else "LIVE HOST AUDIT"} &bull; Zero passwords read or stored.', body),
        HRFlowable(width='100%', thickness=2, color=colors.HexColor('#0284c7'), spaceAfter=12),
    ]

    kpi = Table([[
        Paragraph(f"<font size='7' color='#64748b'>AUDIT SCORE</font><br/><font size='18' color='#0284c7'><b>{sc['audit_score']}/100 ({sc['grade']})</b></font>", body),
        Paragraph(f"<font size='7' color='#64748b'>PROJECTED AFTER FIXES</font><br/><font size='18' color='#059669'><b>{audit['projected_score']}/100 ({audit['projected_grade']})</b></font>", body),
        Paragraph(f"<font size='7' color='#64748b'>CONTROLS</font><br/><font size='13'><b>Pass:{sc['passed']} Warn:{sc['warned']} Fail:{sc['failed']}</b></font>", body),
        Paragraph(f"<font size='7' color='#64748b'>PROFILES AUDITED</font><br/><font size='14'><b>{len(audit['profiles'])} ({audit['profiles_flagged']} risky)</b></font>", body),
    ]], colWidths=[1.85 * inch, 2.0 * inch, 1.9 * inch, 1.55 * inch])
    kpi.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8fafc')), ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')), ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')), ('PADDING', (0, 0), (-1, -1), 8)]))
    story.append(kpi)

    # Vector Bar Chart: Current vs Projected + Sub-Scores
    d = Drawing(480, 120)
    d.add(String(240, 106, 'Wi-Fi Security Sub-Scores & Projected Lift (%)', textAnchor='middle', fontName='Helvetica-Bold', fontSize=9, fillColor=colors.HexColor('#1e293b')))
    bc = HorizontalBarChart()
    bc.x = 120; bc.y = 14; bc.height = 82; bc.width = 320
    ws = audit['wifi']['scores']
    bc.data = [[ws['ux_score'], ws['congestion_score'], ws['security_score'], ws['rf_score'], sc['audit_score'], audit['projected_score']]]
    bc.categoryAxis.categoryNames = ['UX Latency', 'Spectrum', 'Security', 'RF Signal', 'Audit Score', 'Projected Fix']
    bc.valueAxis.valueMin = 0; bc.valueAxis.valueMax = 100
    bc.bars[0].fillColor = colors.HexColor('#0284c7')
    bc.bars[0].strokeColor = None
    bc.categoryAxis.labels.fontSize = 7.5
    d.add(bc)
    story.append(Spacer(1, 8))
    story.append(d)

    # 10-Control Matrix
    story.append(Paragraph('1. 10-Control CIS / NIST Wi-Fi Benchmark Matrix', h2))
    c_rows = [[Paragraph('ID', th), Paragraph('Control', th), Paragraph('Status', th), Paragraph('Observed', th), Paragraph('Recommended Fix', th)]]
    for c in sc['controls']:
        col = '#059669' if c['status'] == 'Pass' else ('#d97706' if c['status'] == 'Warn' else '#dc2626')
        c_rows.append([
            Paragraph(safe_xml(c['code']), td),
            Paragraph(f'<b>{safe_xml(c["title"])}</b><br/><font color="#64748b">{safe_xml(c["ref"])}</font>', td),
            Paragraph(f'<font color="{col}"><b>{safe_xml(c["status"].upper())}</b></font>', td),
            Paragraph(safe_xml(c['observed'][:50]), td),
            Paragraph(safe_xml(c['fix'][:110]), td),
        ])
    ct = Table(c_rows, colWidths=[0.55 * inch, 1.95 * inch, 0.65 * inch, 1.45 * inch, 2.7 * inch], repeatRows=1)
    ct.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')), ('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#cbd5e1')), ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f1f5f9')]), ('PADDING', (0, 0), (-1, -1), 4), ('VALIGN', (0, 0), (-1, -1), 'TOP')]))
    story.append(ct)

    # Saved Profiles Hygiene Table
    story.append(Paragraph('2. Saved Wi-Fi Profile Security Hygiene (No Passwords Accessed)', h2))
    p_rows = [[Paragraph('Profile', th), Paragraph('Auth', th), Paragraph('Auto-Join', th), Paragraph('MAC Rand.', th), Paragraph('Risk', th), Paragraph('Findings', th)]]
    for p in audit['profiles'][:20]:
        rc = '#dc2626' if p['risk_score'] >= 40 else ('#d97706' if p['risk_score'] >= 20 else '#059669')
        p_rows.append([
            Paragraph(safe_xml(p['name']), td),
            Paragraph(safe_xml(p['primary_auth']), td),
            Paragraph('Auto' if p['is_auto_connect'] else 'Manual', td),
            Paragraph(safe_xml(p['mac_randomization']), td),
            Paragraph(f'<font color="{rc}"><b>{p["risk_score"]}/100</b></font>', td),
            Paragraph(safe_xml('; '.join(p['issues'])[:120] or 'Clean'), td),
        ])
    if len(p_rows) > 1:
        pt = Table(p_rows, colWidths=[1.35 * inch, 1.15 * inch, 0.65 * inch, 0.8 * inch, 0.7 * inch, 2.65 * inch], repeatRows=1)
        pt.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')), ('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#cbd5e1')), ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')]), ('PADDING', (0, 0), (-1, -1), 4)]))
        story.append(pt)
    else:
        story.append(Paragraph('<i>No saved Wi-Fi profiles found on host.</i>', body))

    doc.build(story)


def _build_wifi_html(audit: dict[str, Any]) -> str:
    esc = html.escape
    sc = audit['scorecard']
    rows = ''.join(
        f'<tr><td><code>{esc(c["code"])}</code></td><td><strong>{esc(c["title"])}</strong><div class="m">{esc(c["ref"])}</div></td>'
        f'<td><span class="b {esc(c["status"].lower())}">{esc(c["status"])}</span></td><td>{esc(c["observed"])}</td><td class="m">{esc(c["fix"])}</td></tr>'
        for c in sc['controls']
    )
    prows = ''.join(
        f'<tr><td><strong>{esc(p["name"])}</strong></td><td>{esc(p["primary_auth"])}</td>'
        f'<td>{"Auto" if p["is_auto_connect"] else "Manual"}</td><td>{esc(p["mac_randomization"])}</td>'
        f'<td>{p["risk_score"]}/100</td><td class="m">{esc("; ".join(p["issues"]) or "Clean")}</td></tr>'
        for p in audit['profiles']
    )
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Wi-Fi Security Audit</title>
<style>body{{margin:0;padding:30px;background:#070b14;color:#e2e8f0;font-family:system-ui,sans-serif}}.w{{max-width:1080px;margin:auto}}
.kpis{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0}}.k{{background:#0f1629;border:1px solid #1e293b;border-radius:10px;padding:14px}}
table{{width:100%;border-collapse:collapse;background:#0f1629;border:1px solid #1e293b;margin-top:12px}}th,td{{padding:9px 11px;border-bottom:1px solid #1e293b;text-align:left;font-size:13px}}
th{{background:#1e293b;font-size:11px;text-transform:uppercase}}.m{{color:#94a3b8;font-size:12px}}.b{{padding:2px 8px;border-radius:5px;font-weight:700;font-size:11px}}
.pass{{background:#052e16;color:#86efac}}.warn{{background:#422006;color:#fde047}}.fail{{background:#450a0a;color:#fca5a5}}</style></head>
<body><div class="w"><div style="color:#22d3ee;font-weight:700;font-size:12px">NETGUARDIAN AI v2.0 • WI-FI SECURITY AUDIT</div>
<h1>SSID: {esc(audit['wifi']['interface'].get('ssid') or 'N/A')}</h1><p class="m">No passwords read or stored (`key=clear` strictly blocked).</p>
<div class="kpis"><div class="k">Audit Score<br><strong style="font-size:26px;color:#22d3ee">{sc['audit_score']}/100 ({sc['grade']})</strong></div>
<div class="k">Projected After Fixes<br><strong style="font-size:26px;color:#10b981">{audit['projected_score']}/100 ({audit['projected_grade']})</strong></div>
<div class="k">Pass / Warn / Fail<br><strong style="font-size:22px">{sc['passed']} / {sc['warned']} / {sc['failed']}</strong></div>
<div class="k">Saved Profiles<br><strong style="font-size:22px">{len(audit['profiles'])} ({audit['profiles_flagged']} risky)</strong></div></div>
<h2>10-Control CIS / NIST Benchmark Matrix</h2><table><thead><tr><th>Code</th><th>Control</th><th>Status</th><th>Observed</th><th>Fix</th></tr></thead><tbody>{rows}</tbody></table>
<h2>Saved Profile Hygiene</h2><table><thead><tr><th>Profile</th><th>Auth</th><th>Connect</th><th>MAC Rand</th><th>Risk</th><th>Findings</th></tr></thead><tbody>{prows}</tbody></table></div></body></html>"""
