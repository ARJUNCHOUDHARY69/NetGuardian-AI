from typing import List, Dict, Any

class RiskEngine:
    @staticmethod
    def evaluate_device_risks(ports: List[Dict[str, Any]]) -> List[Dict[str, str]]:
        """
        Analyzes actual open ports and services discovered on a device.
        Returns list of risk finding dictionaries:
        [{'severity': 'Critical', 'title': '...', 'description': '...', 'remediation': '...'}]
        """
        findings = []
        open_port_nums = {p['port'] for p in ports}

        for port in ports:
            pnum = port['port']
            svc = (port.get('service') or '').lower()

            # Rule 1: Telnet (Port 23)
            if pnum == 23 or 'telnet' in svc:
                findings.append({
                    'severity': 'Critical',
                    'title': 'Unencrypted Telnet Management Exposed (Port 23)',
                    'description': 'Telnet transmits authentication credentials and system command traffic in cleartext across the network, making it vulnerable to packet sniffing and session hijacking.',
                    'remediation': 'Disable the Telnet daemon immediately and replace it with secure SSH (Port 22) using key-based authentication.'
                })

            # Rule 2: FTP (Port 21)
            elif pnum == 21 or 'ftp' in svc:
                findings.append({
                    'severity': 'High',
                    'title': 'Unencrypted File Transfer Protocol (FTP) Active (Port 21)',
                    'description': 'Standard FTP transmits user credentials and transferred file contents in plain text.',
                    'remediation': 'Migrate file transfers to SFTP (SSH File Transfer Protocol) or configure FTPS (FTP over TLS) with mandatory encryption.'
                })

            # Rule 3: SMB (Port 445, 139)
            elif pnum in (445, 139) or 'microsoft-ds' in svc or 'netbios' in svc:
                findings.append({
                    'severity': 'High',
                    'title': 'Exposed Server Message Block (SMB) Protocol (Port ' + str(pnum) + ')',
                    'description': 'SMB file and print sharing services exposed to local subnets are common targets for lateral movement and credential relay attacks.',
                    'remediation': 'Block SMB ports at the network perimeter firewall, disable legacy SMBv1, and enforce SMB signing.'
                })

            # Rule 4: RDP (Port 3389)
            elif pnum == 3389 or 'rdp' in svc or 'ms-wbt-server' in svc:
                findings.append({
                    'severity': 'High',
                    'title': 'Remote Desktop Protocol (RDP) Service Exposed (Port 3389)',
                    'description': 'RDP exposed on standard port 3389 is frequently targeted by brute-force attacks and remote code execution vulnerabilities.',
                    'remediation': 'Restrict RDP access via corporate VPN, enforce Network Level Authentication (NLA), and implement account lockout policies.'
                })

            # Rule 5: Database Ports (3306, 5432, 1433, 27017, 6379)
            elif pnum in (3306, 5432, 1433, 27017, 6379):
                db_names = {3306: 'MySQL', 5432: 'PostgreSQL', 1433: 'MS-SQL', 27017: 'MongoDB', 6379: 'Redis'}
                db_type = db_names.get(pnum, 'Database System')
                findings.append({
                    'severity': 'Critical' if pnum in (27017, 6379) else 'High',
                    'title': f'Exposed {db_type} Database Listener Socket (Port {pnum})',
                    'description': f'{db_type} database listener is directly accessible over the network interface.',
                    'remediation': f'Bind {db_type} to loopback (127.0.0.1) if external access is not required, or enforce TLS encryption and firewall ACL rules.'
                })

            # Rule 6: SSH (Port 22)
            elif pnum == 22 or 'ssh' in svc:
                findings.append({
                    'severity': 'Low',
                    'title': 'Standard SSH Service Detected (Port 22)',
                    'description': 'SSH management service is listening on default port 22.',
                    'remediation': 'Ensure root login is disabled in sshd_config, enforce key-based authentication, and configure brute-force protection (e.g. fail2ban).'
                })

        # Rule 7: Unencrypted HTTP (Port 80) without HTTPS (Port 443)
        if 80 in open_port_nums and 443 not in open_port_nums:
            findings.append({
                'severity': 'Medium',
                'title': 'HTTP Web Server Exposed Without HTTPS TLS Encryption',
                'description': 'The web server responds to HTTP requests on port 80 but lacks HTTPS TLS encryption on port 443.',
                'remediation': 'Install a valid SSL/TLS certificate and configure HTTP-to-HTTPS automatic redirection (HSTS).'
            })

        return findings

    @staticmethod
    def calculate_scan_risk_score(devices: List[Any]) -> int:
        """
        Calculates an overall network posture risk score between 0 (Lowest Risk) and 100 (Highest Critical Risk).
        Scoring logic:
        - Critical Finding: +25 points
        - High Finding: +15 points
        - Medium Finding: +8 points
        - Low Finding: +2 points
        """
        total_score = 0

        for dev in devices:
            for f in dev.findings:
                if f.severity == 'Critical':
                    total_score += 25
                elif f.severity == 'High':
                    total_score += 15
                elif f.severity == 'Medium':
                    total_score += 8
                elif f.severity == 'Low':
                    total_score += 2

        # Cap score at 100 max
        return min(100, total_score)
