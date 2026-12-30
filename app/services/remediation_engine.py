"""Self-healing remediation playbook generator and safe read-only/advisory hardening scripts."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def build_windows_hardening_script(context_label: str = 'Wi-Fi & LAN', dns_ip: str = '1.1.1.1') -> str:
    """
    Generates a safe, commented PowerShell diagnostic & hardening helper script
    for explicit user review and execution. Never auto-executed by the server!
    """
    ts = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    return f"""<#
.SYNOPSIS
    NetGuardian AI v2.0 - Safe Defensive Hardening & Diagnostics Script
.DESCRIPTION
    Context: {context_label}
    Generated: {ts}
    REVIEW EVERY COMMAND BEFORE RUNNING IN AN ELEVATED POWERSHELL SESSION.
    By default, mutating lines are prefixed with # (commented out) for safety.
#>

Write-Host "=== NetGuardian AI Local Security Audit ===" -ForegroundColor Cyan

# 1. Inspect Wi-Fi Adapter & Current Encryption
netsh wlan show interfaces

# 2. Check Windows Firewall Profile Status
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | Format-Table -AutoSize

# 3. Inspect Active Listening TCP Ports (check for unintended 21, 23, 445, 3389, 6379)
Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess | Sort-Object LocalPort | Format-Table -AutoSize

# 4. Check SMBv1 Protocol State (Should be Disabled)
Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue | Select-Object FeatureName, State

# 5. Inspect Current DNS Servers
Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object {{ $_.ServerAddresses.Count -gt 0 }} | Format-Table -AutoSize

# ---------------------------------------------------------------------------
# OPTIONAL REMEDIATION ACTIONS (Uncomment ONLY after reviewing carefully)
# ---------------------------------------------------------------------------

# [A] Disable legacy SMBv1 (stops EternalBlue / WannaCry vectors)
# Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart

# [B] Flush stale DNS cache
# Clear-DnsClientCache

# [C] Enable Network Level Authentication (NLA) for RDP
# Set-ItemProperty -Path "HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" -Name "UserAuthentication" -Value 1

# [D] Switch Wi-Fi DNS to encrypted-capable resolver ({dns_ip})
# $iface = (Get-NetAdapter | Where-Object {{ $_.Status -eq 'Up' -and $_.PhysicalMediaType -like '*802.11*' }} | Select-Object -First 1).Name
# if ($iface) {{ Set-DnsClientServerAddress -InterfaceAlias $iface -ServerAddresses ("{dns_ip}", "9.9.9.9") }}

# [E] Block inbound RPC (135) & SMB (445) on Public/Untrusted Wi-Fi profiles
# New-NetFirewallRule -DisplayName "NetGuardian Block SMB Public" -Direction Inbound -LocalPort 445 -Protocol TCP -Profile Public -Action Block
# New-NetFirewallRule -DisplayName "NetGuardian Block RPC Public" -Direction Inbound -LocalPort 135 -Protocol TCP -Profile Public -Action Block

Write-Host "=== Audit Complete ===" -ForegroundColor Green
"""


def build_router_checklist(recommended_24: int = 1, recommended_5: int = 36) -> list[dict[str, Any]]:
    """Structured router/AP hardening playbook mapped to CIS/NIST controls."""
    return [
        {
            'id': 'wifi-wpa3',
            'title': 'Upgrade Wireless Security to WPA3-SAE + PMF (802.11w)',
            'priority': 'Critical',
            'control': 'CIS v8 12.6 / PR.DS-2',
            'steps': 'Disable WEP, WPA1, and TKIP. Set Security Mode to WPA3-Personal (or WPA2/WPA3 Mixed for older IoT) with AES-CCMP/GCMP and Protected Management Frames ON.',
        },
        {
            'id': 'wifi-wps',
            'title': 'Disable WPS (Wi-Fi Protected Setup)',
            'priority': 'High',
            'control': 'CIS v8 4.1 / PR.AA-3',
            'steps': 'WPS 8-digit PIN is trivially brute-forced (Reaver/PixieDust). Turn off both PIN and push-button WPS permanently.',
        },
        {
            'id': 'wifi-rf-plan',
            'title': f'Optimize RF Channels (2.4 GHz -> Ch {recommended_24} | 5 GHz -> Ch {recommended_5})',
            'priority': 'Medium',
            'control': 'PR.IR-4',
            'steps': f'Lock 2.4 GHz strictly to 20 MHz width on Channel {recommended_24}. Move 5 GHz off DFS radar channels to non-DFS Channel {recommended_5} (40/80 MHz).',
        },
        {
            'id': 'vlan-iot',
            'title': 'Isolate IoT & Guest Clients on Separate VLAN / Guest SSID',
            'priority': 'High',
            'control': 'CIS v8 12.2 / PR.IR-1',
            'steps': 'Enable Client/AP Isolation on Guest networks and block lateral routing from smart cameras/TVs to laptops and servers.',
        },
        {
            'id': 'dns-doh',
            'title': 'Enable Encrypted DNS (DoH / DoT) & Router Firmware Auto-Update',
            'priority': 'Medium',
            'control': 'CIS v8 9.2 / PR.PS-2',
            'steps': 'Configure upstream Quad9 (9.9.9.9) or Cloudflare (1.1.1.1) with DoH/DoT, disable WAN remote admin, disable UPnP, and enable automatic firmware patching.',
        },
    ]
