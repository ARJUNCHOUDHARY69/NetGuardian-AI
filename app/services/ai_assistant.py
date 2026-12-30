"""
AI Security Copilot Engine:
Supports DeepSeek API (deepseek-chat), optional OpenAI-compatible fallback,
and a rich deterministic local analyst synthesizing live Scan + Wi-Fi + Anomaly + CVE telemetry.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any

import requests
from flask import current_app
from flask_login import current_user

from app.models.anomaly import AnomalyEvent
from app.models.device import Device
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.wifi_snapshot import WifiSnapshot

logger = logging.getLogger('AIAssistantService')


class AIAssistantService:
    @staticmethod
    def generate_response(user_query: str, history: list[dict[str, str]] | None = None) -> str:
        """Generates contextual defensive cybersecurity advice."""
        clean_query = (user_query or '').strip()[:2000]
        if not clean_query:
            return 'Please enter a cybersecurity question about your network, Wi-Fi health, CVEs, or anomalies.'

        context_dict = AIAssistantService._gather_context()
        context_text = AIAssistantService._format_context(context_dict)

        deepseek_key = os.getenv('DEEPSEEK_API_KEY') or (current_app.config.get('DEEPSEEK_API_KEY') if current_app else '')
        openai_key = os.getenv('OPENAI_API_KEY') or (current_app.config.get('OPENAI_API_KEY') if current_app else '')

        provider = None
        if deepseek_key and deepseek_key.startswith('sk-'):
            base_url = (current_app.config.get('DEEPSEEK_BASE_URL') if current_app else 'https://api.deepseek.com').rstrip('/')
            model = (current_app.config.get('DEEPSEEK_MODEL') if current_app else 'deepseek-chat')
            provider = (f'{base_url}/chat/completions', deepseek_key, model)
        elif openai_key and openai_key.startswith('sk-'):
            provider = ('https://api.openai.com/v1/chat/completions', openai_key, 'gpt-4o-mini')

        if provider:
            url, api_key, model = provider
            try:
                messages = [
                    {
                        'role': 'system',
                        'content': (
                            'You are NetGuardian AI v2.0, an elite Senior Defensive Network & Cloud Wi-Fi Security Architect.\n'
                            'Only provide defensive, ethical, remediation-focused guidance for authorized networks.\n'
                            'Reference the user\'s live telemetry below when answering. Use concise Markdown with bullet points and code blocks.\n\n'
                            f'=== LIVE TELEMETRY ===\n{context_text}'
                        ),
                    }
                ]
                for item in (history or [])[-6:]:
                    role = item.get('role')
                    content = (item.get('content') or '')[:800]
                    if role in ('user', 'assistant') and content:
                        messages.append({'role': role, 'content': content})
                messages.append({'role': 'user', 'content': clean_query})

                resp = requests.post(
                    url,
                    json={'model': model, 'messages': messages, 'temperature': 0.25, 'max_tokens': 900},
                    headers={'Authorization': f'Bearer {api_key}', 'Content-Type': 'application/json'},
                    timeout=14,
                )
                if resp.status_code == 200:
                    choices = resp.json().get('choices', [])
                    if choices and choices[0].get('message', {}).get('content'):
                        return choices[0]['message']['content']
                logger.warning(f'AI API returned {resp.status_code}')
            except Exception as exc:
                logger.warning(f'AI provider unavailable, using local analyst engine: {exc}')

        return AIAssistantService._local_analyst_response(clean_query, context_dict, context_text)

    @staticmethod
    def _gather_context() -> dict[str, Any]:
        ctx: dict[str, Any] = {
            'has_scan': False,
            'has_wifi': False,
            'latest_scan': None,
            'top_findings': [],
            'open_anomalies': [],
            'latest_wifi': None,
        }
        try:
            if not current_user or not current_user.is_authenticated:
                return ctx
            uid = current_user.id
            latest_scan = Scan.query.filter_by(user_id=uid).order_by(Scan.started_at.desc()).first()
            if latest_scan:
                ctx['has_scan'] = True
                ctx['latest_scan'] = latest_scan
                findings = (
                    Finding.query.join(Device)
                    .filter(Device.scan_id == latest_scan.id, Finding.status.in_(['Open', 'In Progress']))
                    .order_by(Finding.is_kev.desc(), Finding.priority_score.desc())
                    .limit(8)
                    .all()
                )
                ctx['top_findings'] = findings

            anomalies = (
                AnomalyEvent.query.filter_by(user_id=uid, acknowledged=False)
                .order_by(AnomalyEvent.score.desc(), AnomalyEvent.created_at.desc())
                .limit(6)
                .all()
            )
            ctx['open_anomalies'] = anomalies

            latest_wifi = WifiSnapshot.query.filter_by(user_id=uid).order_by(WifiSnapshot.created_at.desc()).first()
            if latest_wifi:
                ctx['has_wifi'] = True
                ctx['latest_wifi'] = latest_wifi
        except Exception as exc:
            logger.debug(f'Context gathering warning: {exc}')
        return ctx

    @staticmethod
    def _format_context(ctx: dict[str, Any]) -> str:
        lines: list[str] = []
        if ctx['has_scan'] and ctx['latest_scan']:
            s = ctx['latest_scan']
            tag = ' [SIMULATION]' if s.is_simulation else ''
            lines.append(
                f'Latest Audit #{s.id}{tag}: {s.target_subnet} | Health {s.health_score}/100 (Grade {s.security_grade}) '
                f'| Risk {s.overall_risk_score}/100 | Hosts: {s.total_hosts} | Open Ports: {s.open_ports_count} '
                f'| Critical: {s.critical_count} | High: {s.high_count} | CISA KEV: {s.kev_count}'
            )
            for f in ctx['top_findings'][:5]:
                kev = ' [CISA KEV]' if f.is_kev else ''
                cve = f' ({f.cve_reference})' if f.cve_reference else ''
                lines.append(f'  - [{f.severity}{kev}] {f.title}{cve} on {f.device.ip_address if f.device else "?"}')
        else:
            lines.append('No subnet scan recorded yet.')

        if ctx['has_wifi'] and ctx['latest_wifi']:
            w = ctx['latest_wifi']
            lines.append(
                f'Latest Wi-Fi Health: SSID="{w.ssid or "N/A"}" | Health {w.health_score}/100 '
                f'| Band: {w.band} Ch {w.channel} | RSSI: {w.rssi_dbm} dBm ({w.signal_pct}%) '
                f'| Auth: {w.authentication} / {w.cipher} | Optimal Plan: 2.4G Ch {w.recommended_channel_24}, 5G Ch {w.recommended_channel_5}'
            )

        if ctx['open_anomalies']:
            lines.append(f"Unacknowledged Anomalies ({len(ctx['open_anomalies'])}):")
            for a in ctx['open_anomalies'][:4]:
                lines.append(f'  - [{a.severity}] {a.event_type}: {a.title}')
        return '\n'.join(lines)

    @staticmethod
    def _local_analyst_response(query: str, ctx: dict[str, Any], context_text: str) -> str:
        ql = query.lower()

        if any(k in ql for k in ('wifi', 'wi-fi', 'channel', 'signal', 'rssi', 'interference', 'slow', 'evil twin', 'wpa3')):
            w = ctx.get('latest_wifi')
            if w:
                issues = []
                try:
                    issues = json.loads(w.diagnostics_json or '[]')
                except Exception:
                    pass
                top_issues = '\n'.join(f'• **[{i["severity"]}]** {i["title"]} — {i["fix_steps"][0]}' for i in issues[:4]) or '• No major wireless issues detected.'
                return (
                    f'**Cloud Wi-Fi Health Diagnosis (`{w.ssid or "Unknown"}`)**\n\n'
                    f'• **Health Score:** `{w.health_score}/100` (RF: `{w.rf_score}`, Security: `{w.security_score}`, Spectrum: `{w.congestion_score}`, UX: `{w.ux_score}`)\n'
                    f'• **Link Telemetry:** `{w.band}` Ch `{w.channel}` | RSSI `{w.rssi_dbm} dBm` (`{w.signal_pct}%`) | Auth `{w.authentication}`\n'
                    f'• **Recommended Optimal Channels:** 2.4 GHz → `Ch {w.recommended_channel_24}` (20 MHz) | 5 GHz → `Ch {w.recommended_channel_5}` (non-DFS)\n\n'
                    f'**Priority Fixes:**\n{top_issues}'
                )
            return (
                '**Wi-Fi Cloud Optimization Playbook:**\n\n'
                '• Open **Wi-Fi Cloud Studio** to run a live RF, encryption, channel overlap, and UX latency audit.\n'
                '• Enforce **WPA3-SAE** (with PMF / 802.11w) and disable WPS & TKIP.\n'
                '• Keep 2.4 GHz strictly on **Channels 1, 6, or 11 (20 MHz)** and use **5 GHz non-DFS channels (36–48, 149–165)**.'
            )

        if any(k in ql for k in ('kev', 'cve', 'patch', 'critical', 'priorit', 'fix first', 'remediat')):
            top_f = ctx.get('top_findings') or []
            if top_f:
                items = '\n'.join(
                    f'• **[{f.severity}{" • KEV" if f.is_kev else ""}]** {f.title} (`{f.device.ip_address if f.device else "?"}`, Priority `{f.priority_score}/100`) — {f.remediation}'
                    for f in top_f[:5]
                )
                return f'**Prioritized Remediation Queue (CVSS × EPSS × CISA KEV):**\n\n{items}'
            return 'No open CVE or critical findings are currently queued. Launch a network audit or load the Campus Lab Demo to inspect prioritization.'

        if any(k in ql for k in ('arp', 'spoof', 'anomal', 'outlier', 'rogue', 'isolation forest', 'threat')):
            anoms = ctx.get('open_anomalies') or []
            if anoms:
                bullets = '\n'.join(f'• **[{a.severity}] {a.event_type}:** {a.title} (score `{a.score:.2f}`)' for a in anoms[:5])
                return (
                    f'**Active Threat & Anomaly Telemetry ({len(anoms)} open alerts):**\n\n{bullets}\n\n'
                    '• Enable **Dynamic ARP Inspection (DAI)** & **DHCP Snooping** on managed switches, and whitelist trusted MACs/BSSIDs inside the **Threat Center**.'
                )
            return 'No unacknowledged ARP spoofing or Isolation Forest outlier anomalies right now. Run a live scan to compare against your baseline.'

        if any(k in ql for k in ('my network', 'posture', 'summary', 'score', 'audit', 'status', 'dashboard')):
            return f'**NetGuardian AI Live Posture Analysis** *(Local Analyst Engine)*\n\n{context_text}\n\n• Open **Vulnerabilities** for one-click CLI hardening commands, or **Wi-Fi Cloud Studio** to fix wireless interference.'

        if 'telnet' in ql or '23' in ql:
            return (
                '**Telnet Exposure Remediation (TCP/23 — Critical):**\n\n'
                '• Telnet sends passwords and commands in cleartext (`MITRE T1040`).\n'
                '• **Fix:** Disable Telnet daemon and migrate to SSH (TCP/22) with Ed25519 keys.\n'
                '• Command: `sudo systemctl disable --now telnet.socket && sudo ufw deny 23/tcp`'
            )

        if 'smb' in ql or '445' in ql or '139' in ql:
            return (
                '**SMB / NetBIOS Hardening (TCP/445 & 139 — High):**\n\n'
                '• Disable SMBv1 (`EternalBlue / CVE-2017-0144`) and enforce SMB Signing.\n'
                '• Windows PowerShell: `Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true`\n'
                '• Block inbound TCP 445 on Public / Guest Wi-Fi profiles.'
            )

        if 'rdp' in ql or '3389' in ql:
            return (
                '**RDP Hardening (TCP/3389 — High):**\n\n'
                '• Never expose RDP directly to untrusted networks or open Wi-Fi.\n'
                '• Place behind VPN / Zero-Trust access, mandate **NLA**, MFA, and account lockout policies.'
            )

        if 'ftp' in ql or '21' in ql:
            return (
                '**FTP Remediation (TCP/21 — High):**\n\n'
                '• Plaintext FTP exposes credentials and transferred files.\n'
                '• Migrate immediately to **SFTP** (SSH) or **FTPS** with TLS 1.2+.'
            )

        if any(k in ql for k in ('pdf', 'report', 'export', 'sarif', 'compliance', 'nist', 'cis')):
            return (
                '**Executive Reports & Compliance Exports:**\n\n'
                '• Every completed audit automatically compiles a visual **ReportLab PDF** (cover page, vector charts, CVE/KEV matrix, NIST CSF 2.0 & CIS v8 scores).\n'
                '• Go to **Reports Center** to export **PDF, Standalone HTML, JSON, CSV, or SARIF 2.1.0** — all integrity-stamped with SHA-256 checksums.'
            )

        return (
            '**NetGuardian AI Copilot** *(Local Telemetry Analyst — connect `DEEPSEEK_API_KEY` for LLM chat)*\n\n'
            'Ask me about:\n'
            '• **"Summarize my network posture"** — live risk score, health grade & top exposures\n'
            '• **"Fix my Wi-Fi issues"** — channel plan, WPA3 upgrade, RSSI & latency advice\n'
            '• **"What should I patch first?"** — CISA KEV + EPSS + CVSS priority queue\n'
            '• **"Analyze anomalies"** — ARP spoofing, Evil Twin, & Isolation Forest alerts\n'
            '• Specific ports/services: `Telnet`, `SMB`, `RDP`, `FTP`, `Redis`, `TLS`'
        )
