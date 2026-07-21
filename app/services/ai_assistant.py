import os
import logging
import requests
from flask import current_app
from flask_login import current_user
from app.models.scan import Scan
from app.models.finding import Finding
from app.models.device import Device

logger = logging.getLogger('AIAssistantService')

class AIAssistantService:
    @staticmethod
    def generate_response(user_query: str) -> str:
        """
        Generates AI responses using DeepSeek API ('deepseek-chat') with live scan telemetry context.
        Falls back to internal rule engine if API is offline.
        """
        api_key = os.getenv('DEEPSEEK_API_KEY') or (current_app.config.get('DEEPSEEK_API_KEY') if current_app else '')
        
        # Gather live telemetry context
        scan_context = AIAssistantService._build_scan_context()

        if api_key and api_key.startswith('sk-'):
            try:
                system_prompt = (
                    "You are NetGuardian AI, an elite Senior Cybersecurity Auditor & Defensive Network Security Copilot.\n"
                    "You assist security administrators in auditing authorized networks, analyzing open service ports (Telnet, FTP, SMB, RDP, Database Sockets), "
                    "evaluating risk posture scores, and implementing remediation steps.\n\n"
                    f"Current Network Audit Telemetry Context:\n{scan_context}\n\n"
                    "Provide clear, professional, actionable security advice formatted with clean Markdown bolding and bullet points."
                )

                payload = {
                    "model": "deepseek-chat",
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_query}
                    ],
                    "temperature": 0.3,
                    "max_tokens": 1000
                }

                headers = {
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json"
                }

                resp = requests.post(
                    "https://api.deepseek.com/chat/completions",
                    json=payload,
                    headers=headers,
                    timeout=12
                )

                if resp.status_code == 200:
                    result = resp.json()
                    choices = result.get('choices', [])
                    if choices and 'message' in choices[0]:
                        return choices[0]['message']['content']

                logger.warning(f"DeepSeek API call returned status {resp.status_code}: {resp.text}")
            except Exception as e:
                logger.error(f"DeepSeek API Exception: {e}")

        # Fallback to internal rule engine if API call fails or key unconfigured
        return AIAssistantService._fallback_rule_response(user_query, scan_context)

    @staticmethod
    def _build_scan_context() -> str:
        try:
            if not current_user or not current_user.is_authenticated:
                return "User session: Unauthenticated."

            scans = Scan.query.filter_by(user_id=current_user.id).order_by(Scan.started_at.desc()).all()
            if not scans:
                return "No network security audits performed yet. (Zero scan data)."

            latest_scan = scans[0]
            scan_ids = [s.id for s in scans]
            critical_count = Finding.query.join(Device).filter(Device.scan_id.in_(scan_ids), Finding.severity == 'Critical').count()
            high_count = Finding.query.join(Device).filter(Device.scan_id.in_(scan_ids), Finding.severity == 'High').count()

            devices_info = []
            for dev in latest_scan.devices[:5]:
                ports_str = ", ".join([f"{p.port_number}/{p.service_name}" for p in dev.ports]) or "No open ports"
                devices_info.append(f"- IP {dev.ip_address} ({dev.hostname or 'Unknown'}, {dev.vendor or 'N/A'}): Ports [{ports_str}]")

            dev_text = "\n".join(devices_info)

            return (
                f"Latest Subnet Scan Target: {latest_scan.target_subnet}\n"
                f"Status: {latest_scan.status} | Overall Risk Score: {latest_scan.overall_risk_score}/100\n"
                f"Total Discovered Hosts: {latest_scan.total_hosts} | Open Ports: {latest_scan.open_ports_count}\n"
                f"Critical Findings: {critical_count} | High Severity Risks: {high_count}\n"
                f"Sample Host Telemetry:\n{dev_text}"
            )
        except Exception as e:
            return f"Context compilation note: {e}"

    @staticmethod
    def _fallback_rule_response(user_query: str, scan_context: str) -> str:
        query_lower = user_query.lower().strip()

        if any(w in query_lower for w in ['my network', 'my scan', 'my risk', 'posture', 'findings', 'summary', 'audit', 'score']):
            return f"**NetGuardian AI Telemetry Analysis:**\n\n{scan_context}\n\nReview critical findings in your dashboard to apply service mitigations."

        elif 'telnet' in query_lower or '23' in query_lower:
            return (
                "**Telnet Security Alert (Port 23):**\n\n"
                "Telnet transmits credentials in cleartext across the network.\n\n"
                "**Remediation:** Disable Telnet daemon immediately and enforce SSH (Port 22) with key-based authentication."
            )

        elif 'ftp' in query_lower or '21' in query_lower:
            return (
                "**FTP Exposure (Port 21):**\n\n"
                "Migrate plain text FTP file transfers to SFTP (SSH File Transfer Protocol) or FTPS with mandatory TLS encryption."
            )

        elif 'smb' in query_lower or '445' in query_lower or '139' in query_lower:
            return (
                "**SMB Protocol Exposure (Port 445/139):**\n\n"
                "Block perimeter SMB, disable legacy SMBv1, and enforce SMB Signing to prevent relay attacks."
            )

        elif 'rdp' in query_lower or '3389' in query_lower:
            return (
                "**RDP Hardening (Port 3389):**\n\n"
                "Place RDP behind corporate VPN, enable Network Level Authentication (NLA), and enforce MFA."
            )

        else:
            return (
                "I am **NetGuardian AI Assistant**, powered by DeepSeek AI.\n\n"
                "Ask me any cybersecurity question regarding your network posture, open ports (Telnet, FTP, SMB, RDP, Databases), or remediation guidance!"
            )
