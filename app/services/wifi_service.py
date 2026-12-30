"""
Cloud Wi-Fi Diagnostics, RF Spectrum Interference Analyzer, Optimal Channel Planner,
Evil Twin / Rogue AP Watchdog, and Self-Healing Remediation Engine.

Combines real host telemetry (Windows `netsh wlan`, Linux `nmcli`/`iw`, macOS `airport`)
with Mist AI / UniFi / Ekahau-inspired health scoring and explicit Demo RF Lab mode.
"""

from __future__ import annotations

import math
import platform
import re
import subprocess
from typing import Any

from app.services.net_diagnostics import (
    detect_local_arp_conflicts,
    get_default_gateways,
    get_dns_servers,
    run_latency_pipeline,
)
from app.services.oui_database import lookup_mac_vendor
from app.utils.validators import normalize_mac

# Standard Wi-Fi channels
CHANNELS_24 = list(range(1, 14))
NON_OVERLAPPING_24 = [1, 6, 11]
CHANNELS_5_NON_DFS = [36, 40, 44, 48, 149, 153, 157, 161, 165]
CHANNELS_5_DFS = [52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144]
CHANNELS_5_ALL = sorted(CHANNELS_5_NON_DFS + CHANNELS_5_DFS)


def signal_percent_to_dbm(percent: int | None) -> int:
    """Converts Windows 0-100% Wi-Fi signal quality to approximate RSSI (dBm)."""
    if percent is None:
        return -95
    pct = max(0, min(100, int(percent)))
    if pct == 0:
        return -100
    if pct == 100:
        return -50
    return int(round((pct / 2.0) - 100.0))


def classify_band(channel: int | None, band_hint: str = '') -> str:
    hint = (band_hint or '').lower()
    if '6 ghz' in hint or '6ghz' in hint:
        return '6 GHz'
    if '5 ghz' in hint or '5ghz' in hint:
        return '5 GHz'
    if '2.4' in hint:
        return '2.4 GHz'
    if channel is None or channel <= 0:
        return 'Unknown'
    if 1 <= channel <= 14:
        return '2.4 GHz'
    if 32 <= channel <= 177:
        return '5 GHz'
    return '6 GHz'


def classify_wifi_generation(radio_type: str | None, band: str = '') -> str:
    r = (radio_type or '').lower()
    if '802.11be' in r:
        return 'Wi-Fi 7 (802.11be)'
    if '802.11ax' in r:
        return 'Wi-Fi 6E (6 GHz)' if band == '6 GHz' else 'Wi-Fi 6 (802.11ax)'
    if '802.11ac' in r:
        return 'Wi-Fi 5 (802.11ac)'
    if '802.11n' in r:
        return 'Wi-Fi 4 (802.11n)'
    if '802.11g' in r or '802.11a' in r:
        return 'Legacy Wi-Fi (802.11a/g)'
    if '802.11b' in r:
        return 'Obsolete Wi-Fi (802.11b)'
    return radio_type or 'Unknown'


def _run_cmd(cmd: list[str], timeout: int = 8) -> str:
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


def parse_windows_wlan_interface(output: str) -> dict[str, Any]:
    """Parses `netsh wlan show interfaces` output accurately."""
    info: dict[str, Any] = {
        'available': False,
        'connected': False,
        'adapter_name': 'Wi-Fi',
        'adapter_description': 'No wireless interface detected',
        'physical_mac': 'N/A',
        'ssid': None,
        'bssid': None,
        'bssid_vendor': 'Unknown',
        'band': None,
        'channel': None,
        'radio_type': None,
        'generation': 'Unknown',
        'authentication': None,
        'cipher': None,
        'signal_pct': None,
        'rssi_dbm': None,
        'rx_rate_mbps': None,
        'tx_rate_mbps': None,
        'network_type': None,
    }
    if not output or 'no wireless interface' in output.lower():
        return info

    info['available'] = True
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if ':' not in line:
            continue
        key, val = [p.strip() for p in line.split(':', 1)]
        kl = key.lower()
        if kl == 'name':
            info['adapter_name'] = val
        elif kl == 'description':
            info['adapter_description'] = val
        elif kl == 'physical address':
            info['physical_mac'] = normalize_mac(val)
        elif kl == 'state':
            info['connected'] = val.lower() == 'connected'
        elif kl == 'ssid':
            info['ssid'] = val
        elif kl in ('ap bssid', 'bssid'):
            info['bssid'] = normalize_mac(val)
            info['bssid_vendor'] = lookup_mac_vendor(info['bssid'])
        elif kl == 'band':
            info['band'] = val
        elif kl == 'channel':
            try:
                info['channel'] = int(re.sub(r'\D', '', val))
            except ValueError:
                pass
        elif kl == 'network type':
            info['network_type'] = val
        elif kl == 'radio type':
            info['radio_type'] = val
        elif kl == 'authentication':
            info['authentication'] = val
        elif kl == 'cipher':
            info['cipher'] = val
        elif kl == 'signal':
            m = re.search(r'(\d+)', val)
            if m:
                info['signal_pct'] = int(m.group(1))
        elif kl == 'rssi':
            m = re.search(r'(-?\d+)', val)
            if m:
                info['rssi_dbm'] = int(m.group(1))
        elif kl.startswith('receive rate'):
            m = re.search(r'([\d.]+)', val)
            if m:
                info['rx_rate_mbps'] = float(m.group(1))
        elif kl.startswith('transmit rate'):
            m = re.search(r'([\d.]+)', val)
            if m:
                info['tx_rate_mbps'] = float(m.group(1))

    if info['rssi_dbm'] is None and info['signal_pct'] is not None:
        info['rssi_dbm'] = signal_percent_to_dbm(info['signal_pct'])
    info['band'] = classify_band(info['channel'], info['band'] or '')
    info['generation'] = classify_wifi_generation(info['radio_type'], info['band'])
    return info


def parse_windows_wlan_networks(output: str) -> list[dict[str, Any]]:
    """Parses `netsh wlan show networks mode=bssid` into flat BSSID-aware AP list."""
    aps: list[dict[str, Any]] = []
    if not output:
        return aps

    current_ssid = ''
    current_auth = 'Unknown'
    current_enc = 'Unknown'
    current_type = 'Infrastructure'
    current_ap: dict[str, Any] | None = None

    def flush_ap():
        nonlocal current_ap
        if current_ap:
            current_ap['band'] = classify_band(current_ap.get('channel'), current_ap.get('band', ''))
            current_ap['generation'] = classify_wifi_generation(current_ap.get('radio_type'), current_ap['band'])
            current_ap['vendor'] = lookup_mac_vendor(current_ap.get('bssid'))
            if current_ap.get('rssi_dbm') is None and current_ap.get('signal_pct') is not None:
                current_ap['rssi_dbm'] = signal_percent_to_dbm(current_ap['signal_pct'])
            aps.append(current_ap)
            current_ap = None

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if re.match(r'^SSID\s+\d+\s*:', line):
            flush_ap()
            current_ssid = line.split(':', 1)[1].strip() or '<Hidden SSID>'
            current_auth = 'Unknown'
            current_enc = 'Unknown'
            current_type = 'Infrastructure'
            continue
        if line.startswith('Network type'):
            current_type = line.split(':', 1)[1].strip()
            continue
        if line.startswith('Authentication'):
            current_auth = line.split(':', 1)[1].strip()
            continue
        if line.startswith('Encryption'):
            current_enc = line.split(':', 1)[1].strip()
            continue
        if re.match(r'^BSSID\s+\d+\s*:', line):
            flush_ap()
            bssid = normalize_mac(line.split(':', 1)[1].strip())
            current_ap = {
                'ssid': current_ssid,
                'bssid': bssid,
                'authentication': current_auth,
                'encryption': current_enc,
                'network_type': current_type,
                'signal_pct': None,
                'rssi_dbm': None,
                'radio_type': '',
                'band': '',
                'channel': None,
                'width_mhz': 20,
                'is_connected': False,
            }
            continue

        if current_ap is not None:
            if line.startswith('Signal'):
                m = re.search(r'(\d+)', line.split(':', 1)[1])
                if m:
                    current_ap['signal_pct'] = int(m.group(1))
                    current_ap['rssi_dbm'] = signal_percent_to_dbm(int(m.group(1)))
            elif line.startswith('Radio type'):
                current_ap['radio_type'] = line.split(':', 1)[1].strip()
            elif line.startswith('Band'):
                current_ap['band'] = line.split(':', 1)[1].strip()
            elif line.startswith('Channel') and 'utilization' not in line.lower():
                m = re.search(r'(\d+)', line.split(':', 1)[1])
                if m:
                    current_ap['channel'] = int(m.group(1))
                    current_ap['width_mhz'] = 80 if current_ap['channel'] >= 36 else 20
            elif 'channel utilization' in line.lower():
                m = re.search(r'(\d+)', line.split(':', 1)[1])
                if m:
                    current_ap['utilization_pct'] = int(m.group(1))

    flush_ap()
    return aps


def _score_24ghz_channel_interference(aps_24: list[dict[str, Any]], candidate_ch: int) -> float:
    """Computes spectral interference score on a 2.4 GHz channel using cosine overlap weight."""
    interference = 0.0
    for ap in aps_24:
        ch = ap.get('channel')
        if not ch:
            continue
        rssi = ap.get('rssi_dbm') if ap.get('rssi_dbm') is not None else -75
        power = max(0.05, (rssi + 100.0) / 50.0)  # normalized [0.05, 1.0+]
        distance = abs(candidate_ch - ch)
        if distance == 0:
            interference += power * 1.0   # co-channel contention
        elif distance < 5:
            # Adjacent channel spectral bleed (worse than co-channel on 2.4 GHz!)
            overlap = math.cos((distance / 5.0) * (math.pi / 2.0))
            interference += power * overlap * 1.15
    return round(interference, 3)


def _score_5ghz_channel_interference(aps_5: list[dict[str, Any]], candidate_ch: int) -> float:
    """Computes co-channel interference score for 5 GHz UNII channels."""
    interference = 0.0
    for ap in aps_5:
        ch = ap.get('channel')
        if not ch:
            continue
        rssi = ap.get('rssi_dbm') if ap.get('rssi_dbm') is not None else -78
        power = max(0.05, (rssi + 100.0) / 50.0)
        dist = abs(candidate_ch - ch)
        if dist == 0:
            interference += power * 1.0
        elif dist <= 8:
            # 40/80 MHz channel bonding overlap
            interference += power * 0.45
    return round(interference, 3)


def analyze_rf_spectrum(aps: list[dict[str, Any]]) -> dict[str, Any]:
    """Produces per-channel interference profiles and optimal channel recommendations."""
    aps_24 = [a for a in aps if classify_band(a.get('channel'), a.get('band', '')) == '2.4 GHz']
    aps_5 = [a for a in aps if classify_band(a.get('channel'), a.get('band', '')) == '5 GHz']
    aps_6 = [a for a in aps if classify_band(a.get('channel'), a.get('band', '')) == '6 GHz']

    ch24_scores = {ch: _score_24ghz_channel_interference(aps_24, ch) for ch in CHANNELS_24}
    ch5_scores = {ch: _score_5ghz_channel_interference(aps_5, ch) for ch in CHANNELS_5_ALL}

    # Recommend best non-overlapping 2.4 GHz channel (1, 6, or 11)
    best_24 = min(NON_OVERLAPPING_24, key=lambda c: (ch24_scores[c], c))
    # Prefer non-DFS 5 GHz channels to avoid radar drop events
    best_5 = min(CHANNELS_5_NON_DFS, key=lambda c: (ch5_scores[c], c))

    # Build congestion score (0-100, higher = cleaner spectrum)
    max_24 = max(ch24_scores.values(), default=0.0)
    max_5 = max(ch5_scores.values(), default=0.0)
    congestion_penalty = min(65, int(max_24 * 12 + max_5 * 6))
    congestion_score = max(15, 100 - congestion_penalty)

    return {
        'counts': {'2.4 GHz': len(aps_24), '5 GHz': len(aps_5), '6 GHz': len(aps_6)},
        'scores_24': ch24_scores,
        'scores_5': ch5_scores,
        'recommended_24': best_24,
        'recommended_5': best_5,
        'max_interference_24': round(max_24, 2),
        'max_interference_5': round(max_5, 2),
        'congestion_score': congestion_score,
        'dfs_channels_in_use': sorted({a['channel'] for a in aps_5 if a.get('channel') in CHANNELS_5_DFS}),
    }


def detect_evil_twins(
    aps: list[dict[str, Any]],
    whitelisted_bssids: set[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Flags potential Evil Twin / Rogue AP attacks:
    - Same SSID broadcast with mixed security modes (e.g., WPA2/WPA3 vs Open/WEP)
    - Unapproved BSSID claiming a whitelisted SSID
    """
    whitelisted = {b.lower() for b in (whitelisted_bssids or set())}
    by_ssid: dict[str, list[dict[str, Any]]] = {}
    for ap in aps:
        ssid = (ap.get('ssid') or '').strip()
        if not ssid or ssid == '<Hidden SSID>':
            continue
        by_ssid.setdefault(ssid, []).append(ap)

    alerts: list[dict[str, Any]] = []
    for ssid, group in by_ssid.items():
        if len(group) > 1:
            auth_modes = {(a.get('authentication') or '').upper() for a in group}
            has_open = any(('OPEN' in m or 'NONE' in m or 'WEP' in m) for m in auth_modes)
            has_secure = any(('WPA2' in m or 'WPA3' in m or 'SAE' in m) for m in auth_modes)
            if has_open and has_secure:
                alerts.append({
                    'type': 'EVIL_TWIN_DOWNGRADE',
                    'severity': 'Critical',
                    'ssid': ssid,
                    'bssids': [a.get('bssid') for a in group],
                    'description': (
                        f"SSID '{ssid}' is broadcast simultaneously with BOTH secure (WPA2/WPA3) and "
                        f"insecure (Open/WEP) authentication — classic Evil Twin / downgrade attack signature."
                    ),
                })

            vendors = {a.get('vendor') for a in group if a.get('vendor') and 'Unspecified' not in a.get('vendor')}
            if len(vendors) > 2:
                alerts.append({
                    'type': 'SSID_VENDOR_MISMATCH',
                    'severity': 'High',
                    'ssid': ssid,
                    'bssids': [a.get('bssid') for a in group],
                    'description': f"SSID '{ssid}' appears across {len(vendors)} disparate hardware vendors ({', '.join(sorted(vendors)[:3])}).",
                })

        if whitelisted:
            for ap in group:
                bssid = (ap.get('bssid') or '').lower()
                if bssid and bssid != 'n/a' and bssid not in whitelisted:
                    # Only alert if another AP for same SSID IS whitelisted
                    if any((x.get('bssid') or '').lower() in whitelisted for x in group):
                        alerts.append({
                            'type': 'ROGUE_BSSID',
                            'severity': 'Critical',
                            'ssid': ssid,
                            'bssids': [bssid],
                            'description': f"Unauthorized BSSID {bssid} ({ap.get('vendor')}) is advertising whitelisted SSID '{ssid}'.",
                        })
    return alerts


def diagnose_wifi_issues(
    iface: dict[str, Any],
    aps: list[dict[str, Any]],
    spectrum: dict[str, Any],
    evil_twins: list[dict[str, Any]],
    latency: dict[str, Any] | None = None,
    arp_conflicts: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """
    Produces prioritized cloud Wi-Fi diagnostics & self-healing fix cards plus sub-scores:
    {health_score, rf_score, security_score, congestion_score, ux_score}
    """
    issues: list[dict[str, Any]] = []
    rf_score = 100
    sec_score = 100
    cong_score = spectrum.get('congestion_score', 90)
    ux_score = (latency or {}).get('ux_score', 90) if latency else 90

    if not iface.get('connected'):
        issues.append({
            'id': 'wifi-disconnected',
            'category': 'Connectivity',
            'severity': 'Medium',
            'title': 'Wireless Adapter Not Connected to an Active SSID',
            'root_cause': 'No active 802.11 association detected on the primary wireless interface.',
            'impact': 'Live RF link metrics (RSSI, SNR, PHY rate) cannot be sampled until connected.',
            'fix_steps': [
                'Connect to your authorized Wi-Fi network or inspect the Demo RF Lab scenario to preview full diagnostics.',
                'Ensure Windows Location Services is enabled if nearby BSSID scanning returns limited results.',
            ],
            'cli_hint': 'netsh wlan show interfaces',
            'nist_control': 'ID.AM-1',
            'cis_control': 'CIS v8 1.1',
            'auto_action': None,
        })
        rf_score = 50
        sec_score = 70
    else:
        rssi = iface.get('rssi_dbm')
        band = iface.get('band') or ''
        channel = iface.get('channel')
        auth = (iface.get('authentication') or '').upper()
        cipher = (iface.get('cipher') or '').upper()
        radio = (iface.get('radio_type') or '').lower()
        rx = iface.get('rx_rate_mbps') or 0

        # 1. Encryption / Security checks
        if 'OPEN' in auth or 'NONE' in auth:
            sec_score -= 65
            issues.append({
                'id': 'wifi-open-auth',
                'category': 'Wi-Fi Security',
                'severity': 'Critical',
                'title': f"Unencrypted Open Wi-Fi Network ('{iface.get('ssid')}')",
                'root_cause': 'Access point broadcasts with zero Layer-2 wireless encryption.',
                'impact': 'Any nearby attacker can passively sniff unencrypted traffic or launch Evil Twin attacks.',
                'fix_steps': [
                    'Log into the router admin console and set Security Mode to WPA3-Personal (or WPA2/WPA3 Mixed).',
                    'Disable WPS (Wi-Fi Protected Setup) immediately.',
                    'Use an encrypted VPN tunnel if you must stay on a public/open hotspot.',
                ],
                'cli_hint': 'router -> Wireless Settings -> Security -> WPA3-Personal (SAE) / AES-CCMP',
                'nist_control': 'PR.DS-2',
                'cis_control': 'CIS v8 12.6',
                'auto_action': 'download_hardening_script',
            })
        elif 'WEP' in auth or 'TKIP' in cipher or ('WPA-' in auth and 'WPA2' not in auth and 'WPA3' not in auth):
            sec_score -= 45
            issues.append({
                'id': 'wifi-legacy-cipher',
                'category': 'Wi-Fi Security',
                'severity': 'High',
                'title': f"Deprecated Encryption Suite ({auth} / {cipher})",
                'root_cause': 'Legacy WEP, WPA1, or TKIP ciphers have well-known cryptographic recovery attacks.',
                'impact': 'Wireless frames and pre-shared keys can be cracked or injected.',
                'fix_steps': [
                    'Switch router encryption strictly to AES-CCMP or GCMP-256 (disable TKIP).',
                    'Upgrade authentication to WPA3-SAE (or WPA2-PSK AES minimum).',
                ],
                'cli_hint': 'router -> Wireless -> Cipher: AES/CCMP only (disable TKIP)',
                'nist_control': 'PR.DS-2',
                'cis_control': 'CIS v8 12.6',
                'auto_action': 'download_hardening_script',
            })
        elif 'WPA2' in auth and 'WPA3' not in auth:
            sec_score -= 14
            issues.append({
                'id': 'wifi-wpa2-upgrade',
                'category': 'Wi-Fi Security',
                'severity': 'Low',
                'title': 'WPA2-Personal Active — WPA3-SAE Upgrade Recommended',
                'root_cause': f"'{iface.get('ssid')}' uses WPA2-Personal ({cipher}), which lacks forward secrecy and Dragonfly handshake protection against offline dictionary attacks.",
                'impact': 'Captured 4-way handshakes can be tested offline against weak passphrases.',
                'fix_steps': [
                    'Enable WPA2/WPA3 Transition Mode (or WPA3-Personal only if all clients support it).',
                    'Enforce Protected Management Frames (PMF / 802.11w) to block deauthentication DoS floods.',
                    'Use a 16+ character random Wi-Fi passphrase and disable WPS.',
                ],
                'cli_hint': 'router -> Wireless -> Security: WPA3-SAE | PMF (802.11w): Required',
                'nist_control': 'PR.AA-3',
                'cis_control': 'CIS v8 12.6',
                'auto_action': 'download_hardening_script',
            })

        # 2. Signal Strength / RF checks
        if rssi is not None:
            if rssi <= -78:
                rf_score -= 40
                issues.append({
                    'id': 'wifi-weak-signal',
                    'category': 'RF Signal Quality',
                    'severity': 'High',
                    'title': f'Poor Signal Strength Detected ({rssi} dBm / {iface.get("signal_pct")}%)',
                    'root_cause': 'Client is far from the AP or obstructed by concrete walls, metal appliances, or mirrors.',
                    'impact': 'Frequent packet retries, low PHY rates, video call freezes, and roaming drop-offs.',
                    'fix_steps': [
                        'Move closer to the access point or elevate the router to a central open position.',
                        'Add a wired-backhaul Mesh AP node in the weak coverage zone.',
                        'Check the RF Floor-Plan Heatmap tab to simulate optimal AP placement.',
                    ],
                    'cli_hint': 'Target RSSI: > -65 dBm for VoIP/4K | > -70 dBm for general web',
                    'nist_control': 'PR.IR-4',
                    'cis_control': 'CIS v8 12.1',
                    'auto_action': None,
                })
            elif rssi <= -68:
                rf_score -= 18
                issues.append({
                    'id': 'wifi-moderate-signal',
                    'category': 'RF Signal Quality',
                    'severity': 'Medium',
                    'title': f'Marginal Edge Signal Strength ({rssi} dBm)',
                    'root_cause': 'Signal sits near the roaming threshold (-67 to -72 dBm).',
                    'impact': 'Reduced modulation rates (lower throughput) and elevated jitter under load.',
                    'fix_steps': [
                        'Reposition router antennas vertically and clear nearby obstructions.',
                        'If on 5 GHz through multiple walls, compare stability vs a clean 2.4 GHz channel.',
                    ],
                    'cli_hint': 'Target SNR: >= 25 dB (noise floor ~ -92 dBm)',
                    'nist_control': 'PR.IR-4',
                    'cis_control': 'CIS v8 12.1',
                    'auto_action': None,
                })

        # 3. 2.4 GHz / Wi-Fi 6 Adapter underutilization
        adapter_desc = (iface.get('adapter_description') or '').lower()
        if band == '2.4 GHz':
            rf_score -= 12
            issues.append({
                'id': 'wifi-band-24',
                'category': 'RF Optimization',
                'severity': 'Medium',
                'title': f'Connected on Congested 2.4 GHz Band (Channel {channel})',
                'root_cause': '2.4 GHz offers only 3 non-overlapping channels (1, 6, 11) and suffers interference from Bluetooth/microwaves.',
                'impact': 'Higher latency spikes and lower throughput compared to 5 GHz / 6 GHz.',
                'fix_steps': [
                    'Connect to the 5 GHz or 6 GHz SSID for high-bandwidth devices.',
                    f"Keep 2.4 GHz locked to Channel {spectrum.get('recommended_24', 1)} with 20 MHz width only.",
                ],
                'cli_hint': f"Optimal 2.4 GHz plan -> Channel {spectrum.get('recommended_24', 1)} (20 MHz)",
                'nist_control': 'PR.IR-4',
                'cis_control': 'CIS v8 12.1',
                'auto_action': None,
            })

        if 'wi-fi 6' in adapter_desc and '802.11ax' not in radio and band in ('2.4 GHz', '5 GHz'):
            rf_score -= 5
            issues.append({
                'id': 'wifi-gen-mismatch',
                'category': 'RF Optimization',
                'severity': 'Low',
                'title': f"Wi-Fi 6 Adapter Connected to Legacy {iface.get('generation')} AP",
                'root_cause': f"Client adapter ({iface.get('adapter_description')}) supports 802.11ax, but AP negotiates {iface.get('radio_type')}.",
                'impact': 'Missing OFDMA airtime efficiency, Target Wake Time, and higher spectral efficiency.',
                'fix_steps': [
                    'Verify AP firmware enables 802.11ax (Wi-Fi 6) mode if hardware supports it.',
                    'Consider upgrading older Wi-Fi 5 access points in dense multi-device homes/offices.',
                ],
                'cli_hint': f"Current PHY Link: {rx} Mbps Rx / {iface.get('tx_rate_mbps')} Mbps Tx",
                'nist_control': 'ID.AM-2',
                'cis_control': 'CIS v8 12.1',
                'auto_action': None,
            })

        # 4. DFS radar channel warning
        if channel in CHANNELS_5_DFS:
            cong_score -= 10
            issues.append({
                'id': 'wifi-dfs-channel',
                'category': 'RF Optimization',
                'severity': 'Medium',
                'title': f'Operating on 5 GHz DFS Radar Channel ({channel})',
                'root_cause': 'DFS channels must vacate immediately if weather/aviation radar pulses are detected.',
                'impact': 'Sudden 1–10 minute client disconnections and slow AP re-association.',
                'fix_steps': [
                    f"Switch 5 GHz AP channel to non-DFS Channel {spectrum.get('recommended_5', 36)} (UNII-1 or UNII-3).",
                ],
                'cli_hint': f"Recommended non-DFS 5 GHz channel: {spectrum.get('recommended_5', 36)}",
                'nist_control': 'PR.IR-4',
                'cis_control': 'CIS v8 12.1',
                'auto_action': None,
            })

    # 5. Evil Twin / Rogue AP alerts
    for et in evil_twins:
        sec_score -= 40 if et['severity'] == 'Critical' else 20
        issues.append({
            'id': f"evil-twin-{et['ssid']}",
            'category': 'Wireless Threat',
            'severity': et['severity'],
            'title': f"Rogue / Evil Twin AP Warning on '{et['ssid']}'",
            'root_cause': et['description'],
            'impact': 'High risk of Man-in-the-Middle credential theft, DNS hijacking, and session interception.',
            'fix_steps': [
                'Verify authorized AP BSSIDs on the controller or router label.',
                'Disconnect untrusted clients from the suspicious BSSID immediately.',
                'Whitelist trusted BSSIDs in NetGuardian Threat Center → Asset Baseline.',
            ],
            'cli_hint': f"Suspicious BSSIDs: {', '.join(et.get('bssids', []))}",
            'nist_control': 'DE.CM-1',
            'cis_control': 'CIS v8 13.1',
            'auto_action': None,
        })

    # 6. Channel congestion diagnostic
    if spectrum.get('max_interference_24', 0) >= 2.2:
        issues.append({
            'id': 'wifi-24-congestion',
            'category': 'RF Interference',
            'severity': 'High',
            'title': f"Severe 2.4 GHz Co-Channel / Adjacent Interference (Recommend Ch {spectrum.get('recommended_24')})",
            'root_cause': 'Multiple overlapping access points are contending for airtime on adjacent 2.4 GHz channels.',
            'impact': 'High retry rate, packet jitter, and degraded throughput across all nearby clients.',
            'fix_steps': [
                f"Reassign 2.4 GHz AP strictly to non-overlapping Channel {spectrum.get('recommended_24')} (20 MHz width).",
                'Avoid channels 2–5, 7–10, and 12–13 which cause destructive adjacent-channel overlap.',
            ],
            'cli_hint': f"Auto-Plan -> 2.4 GHz Ch {spectrum.get('recommended_24')} | 5 GHz Ch {spectrum.get('recommended_5')}",
            'nist_control': 'PR.IR-4',
            'cis_control': 'CIS v8 12.1',
            'auto_action': None,
        })

    # 7. Latency / DNS diagnostics
    if latency:
        gw = latency.get('gateway', {})
        if gw.get('reachable') and (gw.get('avg_ms') or 0) > 15:
            issues.append({
                'id': 'wifi-gw-latency',
                'category': 'UX Latency',
                'severity': 'Medium',
                'title': f"Elevated Local Gateway Latency ({gw.get('avg_ms')} ms / Jitter {gw.get('jitter_ms')} ms)",
                'root_cause': 'High contention, bufferbloat, or weak Wi-Fi link between endpoint and default gateway.',
                'impact': 'Laggy real-time audio/video meetings, SSH typing delay, and poor gaming responsiveness.',
                'fix_steps': [
                    'Enable SQM / Smart Queue Management (fq_codel/CAKE) on your router.',
                    'Switch to 5 GHz or wired Ethernet to verify whether airtime contention is the cause.',
                ],
                'cli_hint': f"ping -n 10 {gw.get('target')}",
                'nist_control': 'DE.CM-1',
                'cis_control': 'CIS v8 13.6',
                'auto_action': None,
            })

        dns_bench = latency.get('dns_benchmarks', [])
        fastest = latency.get('fastest_dns')
        if dns_bench and fastest:
            curr = dns_bench[0]
            if curr.get('rtt_ms') and fastest.get('rtt_ms') and (curr['rtt_ms'] - fastest['rtt_ms'] > 25):
                issues.append({
                    'id': 'wifi-dns-slow',
                    'category': 'DNS & Privacy',
                    'severity': 'Low',
                    'title': f"Slower DNS Resolver ({curr['ip']}: {curr['rtt_ms']} ms vs {fastest['ip']}: {fastest['rtt_ms']} ms)",
                    'root_cause': 'ISP or gateway DNS forwarder adds extra latency and may lack DNS-over-HTTPS encryption.',
                    'impact': 'Noticeably slower first-connect page loads and unencrypted DNS metadata exposure.',
                    'fix_steps': [
                        f"Configure encrypted DNS-over-HTTPS (DoH) using {fastest['label']} ({fastest['ip']}).",
                        'Verify DNS leak protection and enable DNSSEC if supported by your router.',
                    ],
                    'cli_hint': f"Windows Settings -> Network -> Wi-Fi -> DNS -> {fastest['ip']} (Encrypted DoH: On)",
                    'nist_control': 'PR.DS-2',
                    'cis_control': 'CIS v8 9.2',
                    'auto_action': 'download_hardening_script',
                })
            elif curr.get('ip') and curr['ip'] not in ('1.1.1.1', '9.9.9.9', '8.8.8.8', '1.0.0.1'):
                issues.append({
                    'id': 'wifi-dns-doh',
                    'category': 'DNS & Privacy',
                    'severity': 'Low',
                    'title': f"Plaintext Gateway/ISP DNS Resolver Active ({curr['ip']})",
                    'root_cause': 'Local gateway DNS forwarding sends upstream lookups unencrypted unless DoH/DoT is enabled on router.',
                    'impact': 'Susceptible to ISP snooping or on-path DNS tampering.',
                    'fix_steps': [
                        'Enable DNS-over-HTTPS (DoH) or DNS-over-TLS (DoT) with Cloudflare (1.1.1.1) or Quad9 (9.9.9.9 malware blocking).',
                    ],
                    'cli_hint': 'router/OS -> Enable DoH (9.9.9.9 or 1.1.1.1)',
                    'nist_control': 'PR.DS-2',
                    'cis_control': 'CIS v8 9.2',
                    'auto_action': None,
                })

    # 8. ARP spoofing / conflict check
    for conflict in (arp_conflicts or []):
        sec_score -= 25 if conflict['severity'] == 'Critical' else 12
        issues.append({
            'id': f"arp-{conflict.get('ip') or conflict.get('mac')}",
            'category': 'Layer-2 Integrity',
            'severity': conflict['severity'],
            'title': f"ARP Table Anomaly: {conflict['kind'].replace('_', ' ').title()}",
            'root_cause': conflict['note'],
            'impact': 'Potential Man-in-the-Middle traffic interception on the local LAN/Wi-Fi segment.',
            'fix_steps': [
                'Inspect ARP cache entries (`arp -a`) to confirm whether conflicting IPs belong to a VM bridge or rogue host.',
                'Enable Dynamic ARP Inspection (DAI) and DHCP Snooping on managed switches.',
                'Configure static ARP entry for your default gateway if actively under attack.',
            ],
            'cli_hint': 'arp -a  |  netsh interface ipv4 show neighbors',
            'nist_control': 'DE.CM-1',
            'cis_control': 'CIS v8 13.3',
            'auto_action': None,
        })

    # 9. Limited visibility note (e.g., Windows 11 Location permission)
    if len(aps) <= 1 and iface.get('connected'):
        issues.append({
            'id': 'wifi-limited-bssid',
            'category': 'Telemetry Info',
            'severity': 'Low',
            'title': 'Neighboring Wi-Fi AP Scan Returned Only 1 Network',
            'root_cause': 'Windows 11 restricts non-connected SSID/BSSID enumeration when Location Services is turned off or driver cache has not refreshed.',
            'impact': 'Spectrum analyzer shows only your currently connected AP until OS location access is enabled (or preview the Campus RF Lab mode).',
            'fix_steps': [
                'Optional: Windows Settings → Privacy & Security → Location → allow desktop apps to access Wi-Fi scan list.',
                'Alternatively click "Load Campus RF Lab" to inspect full multi-AP interference, Evil Twin, and DFS scenarios.',
            ],
            'cli_hint': 'netsh wlan show networks mode=bssid',
            'nist_control': 'ID.AM-1',
            'cis_control': 'CIS v8 1.1',
            'auto_action': None,
        })

    rf_score = max(0, min(100, rf_score))
    sec_score = max(0, min(100, sec_score))
    cong_score = max(0, min(100, cong_score))
    ux_score = max(0, min(100, ux_score))

    overall = int(round(rf_score * 0.28 + sec_score * 0.30 + cong_score * 0.22 + ux_score * 0.20))
    sev_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}
    issues.sort(key=lambda i: sev_order.get(i['severity'], 9))

    scores = {
        'health_score': overall,
        'rf_score': rf_score,
        'security_score': sec_score,
        'congestion_score': cong_score,
        'ux_score': ux_score,
    }
    return issues, scores


def scan_live_wifi(run_latency: bool = False, whitelisted_bssids: set[str] | None = None) -> dict[str, Any]:
    """Runs a real read-only Wi-Fi audit on the local host with graceful cross-platform fallback."""
    system = platform.system()
    if system == 'Windows':
        iface_raw = _run_cmd(['netsh', 'wlan', 'show', 'interfaces'])
        nets_raw = _run_cmd(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'])
        iface = parse_windows_wlan_interface(iface_raw)
        aps = parse_windows_wlan_networks(nets_raw)
        # Ensure connected AP entry has full signal/channel/BSSID data even if Windows omitted BSSID block
        if iface.get('connected') and iface.get('bssid') and iface['bssid'] != 'N/A':
            matched = False
            for ap in aps:
                if ap.get('ssid') == iface.get('ssid'):
                    ap['is_connected'] = True
                    if not ap.get('bssid') or ap['bssid'] == 'N/A':
                        ap['bssid'] = iface['bssid']
                        ap['vendor'] = iface['bssid_vendor']
                    if ap.get('channel') is None:
                        ap['channel'] = iface['channel']
                    if ap.get('rssi_dbm') is None:
                        ap['rssi_dbm'] = iface['rssi_dbm']
                        ap['signal_pct'] = iface['signal_pct']
                    if not ap.get('radio_type'):
                        ap['radio_type'] = iface['radio_type'] or ''
                    ap['band'] = classify_band(ap.get('channel'), iface.get('band') or '')
                    ap['generation'] = classify_wifi_generation(ap.get('radio_type'), ap['band'])
                    matched = True
                    break
            if not matched:
                aps.insert(0, {
                    'ssid': iface.get('ssid') or 'Connected Wi-Fi',
                    'bssid': iface['bssid'],
                    'vendor': iface['bssid_vendor'],
                    'authentication': iface.get('authentication') or 'Unknown',
                    'encryption': iface.get('cipher') or 'Unknown',
                    'network_type': iface.get('network_type') or 'Infrastructure',
                    'signal_pct': iface.get('signal_pct'),
                    'rssi_dbm': iface.get('rssi_dbm'),
                    'radio_type': iface.get('radio_type') or '',
                    'band': iface.get('band') or 'Unknown',
                    'channel': iface.get('channel'),
                    'width_mhz': 80 if (iface.get('channel') or 0) >= 36 else 20,
                    'generation': iface.get('generation'),
                    'is_connected': True,
                })
    else:
        iface = {
            'available': False, 'connected': False, 'adapter_name': 'wlan0',
            'adapter_description': f'{system} Wi-Fi probe', 'physical_mac': 'N/A',
            'ssid': None, 'bssid': None, 'bssid_vendor': 'Unknown', 'band': None,
            'channel': None, 'radio_type': None, 'generation': 'Unknown',
            'authentication': None, 'cipher': None, 'signal_pct': None,
            'rssi_dbm': None, 'rx_rate_mbps': None, 'tx_rate_mbps': None,
        }
        aps = []

    spectrum = analyze_rf_spectrum(aps)
    evil_twins = detect_evil_twins(aps, whitelisted_bssids)
    arp_conflicts = detect_local_arp_conflicts()
    gateways = get_default_gateways()
    dns_servers = get_dns_servers()
    latency = run_latency_pipeline(gateways.get('primary'), dns_servers) if run_latency else None
    issues, scores = diagnose_wifi_issues(iface, aps, spectrum, evil_twins, latency, arp_conflicts)

    return {
        'is_simulation': False,
        'interface': iface,
        'networks': aps,
        'spectrum': spectrum,
        'evil_twins': evil_twins,
        'arp_conflicts': arp_conflicts,
        'gateway': gateways.get('primary'),
        'dns_servers': dns_servers,
        'latency': latency,
        'issues': issues,
        'scores': scores,
    }


def build_demo_wifi_payload() -> dict[str, Any]:
    """
    Explicitly labeled simulated enterprise/campus RF scenario for academic demos,
    showcasing multi-AP congestion, DFS channel usage, Evil Twin downgrade, and weak RSSI.
    """
    iface = {
        'available': True,
        'connected': True,
        'adapter_name': 'Wi-Fi (LAB SIM)',
        'adapter_description': 'MediaTek Wi-Fi 6 MT7921 Wireless LAN Card',
        'physical_mac': '02:00:00:00:00:01',
        'ssid': 'CampusNet-Corp',
        'bssid': '18:e8:29:44:10:a1',
        'bssid_vendor': 'Ubiquiti Networks',
        'band': '5 GHz',
        'channel': 52,
        'radio_type': '802.11ax',
        'generation': 'Wi-Fi 6 (802.11ax)',
        'authentication': 'WPA2-Personal',
        'cipher': 'CCMP',
        'signal_pct': 64,
        'rssi_dbm': -68,
        'rx_rate_mbps': 648.5,
        'tx_rate_mbps': 576.0,
        'network_type': 'Infrastructure',
    }
    aps = [
        {'ssid': 'CampusNet-Corp', 'bssid': '18:e8:29:44:10:a1', 'vendor': 'Ubiquiti Networks', 'authentication': 'WPA2-Personal', 'encryption': 'CCMP', 'signal_pct': 64, 'rssi_dbm': -68, 'radio_type': '802.11ax', 'band': '5 GHz', 'channel': 52, 'width_mhz': 80, 'generation': 'Wi-Fi 6 (802.11ax)', 'is_connected': True, 'utilization_pct': 62},
        {'ssid': 'CampusNet-Corp', 'bssid': 'd8:f1:5b:99:fe:02', 'vendor': 'Espressif Systems', 'authentication': 'Open', 'encryption': 'None', 'signal_pct': 82, 'rssi_dbm': -59, 'radio_type': '802.11n', 'band': '2.4 GHz', 'channel': 6, 'width_mhz': 20, 'generation': 'Wi-Fi 4 (802.11n)', 'is_connected': False, 'utilization_pct': 74},
        {'ssid': 'CampusNet-Guest', 'bssid': '18:e8:29:44:10:a2', 'vendor': 'Ubiquiti Networks', 'authentication': 'WPA3-Personal', 'encryption': 'GCMP-256', 'signal_pct': 72, 'rssi_dbm': -64, 'radio_type': '802.11ax', 'band': '5 GHz', 'channel': 36, 'width_mhz': 40, 'generation': 'Wi-Fi 6 (802.11ax)', 'is_connected': False, 'utilization_pct': 28},
        {'ssid': 'Neighbor-Fiber-24G', 'bssid': '50:c7:bf:21:88:0a', 'vendor': 'TP-Link Technologies', 'authentication': 'WPA2-Personal', 'encryption': 'CCMP', 'signal_pct': 76, 'rssi_dbm': -62, 'radio_type': '802.11n', 'band': '2.4 GHz', 'channel': 6, 'width_mhz': 20, 'generation': 'Wi-Fi 4 (802.11n)', 'is_connected': False, 'utilization_pct': 81},
        {'ssid': 'Cafe-Hotspot-3', 'bssid': 'c8:3a:35:04:77:c1', 'vendor': 'Tenda Technology', 'authentication': 'WPA2-Personal', 'encryption': 'TKIP', 'signal_pct': 58, 'rssi_dbm': -71, 'radio_type': '802.11n', 'band': '2.4 GHz', 'channel': 3, 'width_mhz': 40, 'generation': 'Wi-Fi 4 (802.11n)', 'is_connected': False, 'utilization_pct': 69},
        {'ssid': 'Lab-Mesh-North', 'bssid': '74:83:c2:11:30:b4', 'vendor': 'Ubiquiti Networks', 'authentication': 'WPA2-Personal', 'encryption': 'CCMP', 'signal_pct': 54, 'rssi_dbm': -73, 'radio_type': '802.11ac', 'band': '2.4 GHz', 'channel': 6, 'width_mhz': 20, 'generation': 'Wi-Fi 5 (802.11ac)', 'is_connected': False, 'utilization_pct': 58},
        {'ssid': 'Printer-Direct-HP', 'bssid': '28:92:4a:66:02:f9', 'vendor': 'HP Inc.', 'authentication': 'WPA2-Personal', 'encryption': 'CCMP', 'signal_pct': 60, 'rssi_dbm': -70, 'radio_type': '802.11n', 'band': '2.4 GHz', 'channel': 11, 'width_mhz': 20, 'generation': 'Wi-Fi 4 (802.11n)', 'is_connected': False, 'utilization_pct': 34},
        {'ssid': 'Exec-WiFi-5G', 'bssid': 'b8:38:61:70:aa:11', 'vendor': 'Cisco Meraki', 'authentication': 'WPA3-Personal', 'encryption': 'CCMP', 'signal_pct': 48, 'rssi_dbm': -76, 'radio_type': '802.11ax', 'band': '5 GHz', 'channel': 44, 'width_mhz': 80, 'generation': 'Wi-Fi 6 (802.11ax)', 'is_connected': False, 'utilization_pct': 22},
        {'ssid': 'SmartHome-IoT', 'bssid': '24:0a:c4:91:55:2d', 'vendor': 'Espressif Systems', 'authentication': 'WPA2-Personal', 'encryption': 'CCMP', 'signal_pct': 69, 'rssi_dbm': -65, 'radio_type': '802.11n', 'band': '2.4 GHz', 'channel': 8, 'width_mhz': 20, 'generation': 'Wi-Fi 4 (802.11n)', 'is_connected': False, 'utilization_pct': 55},
    ]
    latency = {
        'gateway': {'target': '192.168.10.1', 'reachable': True, 'sent': 4, 'received': 4, 'loss_pct': 0.0, 'avg_ms': 18.4, 'min_ms': 6.2, 'max_ms': 34.8, 'jitter_ms': 11.2, 'samples_ms': [6.2, 19.5, 34.8, 13.1]},
        'wan': {'target': '1.1.1.1', 'reachable': True, 'sent': 4, 'received': 4, 'loss_pct': 2.0, 'avg_ms': 46.2, 'min_ms': 31.0, 'max_ms': 69.5, 'jitter_ms': 14.3, 'samples_ms': [31.0, 44.5, 69.5, 39.8]},
        'dns_servers': ['192.168.10.1'],
        'dns_benchmarks': [
            {'label': 'Current DNS', 'ip': '192.168.10.1', 'rtt_ms': 64.5, 'supports_doh': False},
            {'label': 'Cloudflare', 'ip': '1.1.1.1', 'rtt_ms': 19.2, 'supports_doh': True},
            {'label': 'Quad9 Security', 'ip': '9.9.9.9', 'rtt_ms': 24.8, 'supports_doh': True},
            {'label': 'Google DNS', 'ip': '8.8.8.8', 'rtt_ms': 27.1, 'supports_doh': True},
        ],
        'fastest_dns': {'label': 'Cloudflare', 'ip': '1.1.1.1', 'rtt_ms': 19.2, 'supports_doh': True},
        'tls_wan': {'target': 'www.cloudflare.com', 'reachable': True, 'tcp_ms': 29.4, 'tls_ms': 48.2, 'total_ms': 77.6, 'tls_version': 'TLSv1.3'},
        'ux_score': 68,
    }
    spectrum = analyze_rf_spectrum(aps)
    evil_twins = detect_evil_twins(aps, {'18:e8:29:44:10:a1'})
    arp_conflicts = [{
        'kind': 'IP_MAC_CONFLICT',
        'ip': '192.168.10.1',
        'macs': ['18:e8:29:44:10:01', 'de:ad:be:ef:42:99'],
        'severity': 'Critical',
        'note': 'Gateway IP 192.168.10.1 observed with two distinct MAC addresses (simulated ARP spoofing drill).',
    }]
    issues, scores = diagnose_wifi_issues(iface, aps, spectrum, evil_twins, latency, arp_conflicts)
    return {
        'is_simulation': True,
        'interface': iface,
        'networks': aps,
        'spectrum': spectrum,
        'evil_twins': evil_twins,
        'arp_conflicts': arp_conflicts,
        'gateway': '192.168.10.1',
        'dns_servers': ['192.168.10.1'],
        'latency': latency,
        'issues': issues,
        'scores': scores,
    }
