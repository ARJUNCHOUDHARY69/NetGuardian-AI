"""
Risk Prioritization, Compliance Mapping (NIST CSF 2.0 / CIS v8 / MITRE ATT&CK),
CVSS × EPSS × KEV Scoring, and NetworkX Attack-Graph Blast-Radius Engine.
"""

from __future__ import annotations

from typing import Any

import networkx as nx

from app.services.cve_intel import CVEIntelService

SEVERITY_BASE_WEIGHT = {'Critical': 10.0, 'High': 7.5, 'Medium': 5.0, 'Low': 2.0}


def compute_priority_score(severity: str, cvss: float = 0.0, epss: float = 0.0, is_kev: bool = False) -> float:
    """
    Computes unified triage priority (0–100) blending CVSS intrinsic severity,
    EPSS exploit probability, and CISA KEV active exploitation status.
    """
    eff_cvss = cvss if cvss > 0 else SEVERITY_BASE_WEIGHT.get(severity, 3.0)
    base = (eff_cvss / 10.0) * 55.0
    exploit_boost = max(0.0, min(1.0, epss)) * 25.0
    kev_boost = 20.0 if is_kev else 0.0
    return round(min(100.0, base + exploit_boost + kev_boost), 1)


def grade_from_health(health_score: int) -> str:
    if health_score >= 93:
        return 'A+'
    if health_score >= 85:
        return 'A'
    if health_score >= 75:
        return 'B'
    if health_score >= 60:
        return 'C'
    if health_score >= 45:
        return 'D'
    return 'F'


class RiskEngine:
    @staticmethod
    def evaluate_device_risks(
        ports: list[dict[str, Any]],
        os_guess: str = '',
        device_type: str = '',
    ) -> list[dict[str, Any]]:
        """Evaluates open ports, banners, TLS handshakes, HTTP headers, and CVE matches."""
        findings: list[dict[str, Any]] = []
        seen_keys: set[str] = set()
        open_port_nums = {p['port'] for p in ports}

        def add_finding(item: dict[str, Any]) -> None:
            key = f"{item['title']}|{item.get('cve_reference') or ''}"
            if key in seen_keys:
                return
            seen_keys.add(key)
            item.setdefault('category', 'Network Exposure')
            item.setdefault('cvss_score', SEVERITY_BASE_WEIGHT.get(item['severity'], 3.0))
            item.setdefault('epss_score', 0.05)
            item.setdefault('is_kev', False)
            item.setdefault('evidence', '')
            item.setdefault('remediation_cmd', '')
            item.setdefault('mitre_id', 'T1046')
            item.setdefault('nist_control', 'ID.RA-1')
            item.setdefault('cis_control', 'CIS v8 4.8')
            item['priority_score'] = compute_priority_score(
                item['severity'], item['cvss_score'], item['epss_score'], item['is_kev']
            )
            findings.append(item)

        for port in ports:
            pnum = int(port['port'])
            svc = (port.get('service') or '').lower()
            ver = port.get('version') or ''
            banner = port.get('banner') or ''

            # 1. Core port exposure rules
            if pnum == 23 or 'telnet' in svc:
                add_finding({
                    'severity': 'Critical',
                    'category': 'Cleartext Service',
                    'title': 'Unencrypted Telnet Management Exposed (Port 23)',
                    'description': 'Telnet transmits credentials and interactive commands in cleartext, allowing trivial sniffing and session hijacking on shared LAN/Wi-Fi networks.',
                    'evidence': f'TCP/23 open ({ver or "telnet"})',
                    'remediation': 'Disable Telnet immediately and migrate administrative access to SSH (Port 22) with Ed25519 key authentication.',
                    'remediation_cmd': 'sudo systemctl disable --now telnet.socket  # Linux\nDisable-WindowsOptionalFeature -Online -FeatureName TelnetClient',
                    'cvss_score': 9.1,
                    'epss_score': 0.72,
                    'mitre_id': 'T1040',
                    'nist_control': 'PR.DS-2',
                    'cis_control': 'CIS v8 4.8',
                })

            elif pnum == 21 or 'ftp' in svc:
                add_finding({
                    'severity': 'High',
                    'category': 'Cleartext Service',
                    'title': 'Unencrypted File Transfer Protocol (FTP) Active (Port 21)',
                    'description': 'Standard FTP transmits usernames, passwords, and file payloads unencrypted over TCP/21.',
                    'evidence': f'TCP/21 open ({ver or "ftp"})',
                    'remediation': 'Disable legacy FTP and replace with SFTP (over SSH) or FTPS enforcing TLS 1.2+.',
                    'remediation_cmd': 'sudo systemctl disable --now vsftpd && sudo ufw deny 21/tcp',
                    'cvss_score': 7.5,
                    'epss_score': 0.42,
                    'mitre_id': 'T1040',
                    'nist_control': 'PR.DS-2',
                    'cis_control': 'CIS v8 3.10',
                })

            elif pnum in (445, 139) or 'microsoft-ds' in svc or 'netbios' in svc:
                add_finding({
                    'severity': 'High',
                    'category': 'Lateral Movement Risk',
                    'title': f'Exposed SMB / NetBIOS File Sharing (Port {pnum})',
                    'description': 'SMB/NetBIOS exposed across the LAN enables NTLM relay, brute-force attacks, and ransomware worm propagation.',
                    'evidence': f'TCP/{pnum} open ({ver or svc})',
                    'remediation': 'Disable SMBv1, require SMB Signing, segment file shares via VLAN/firewall ACLs, and block TCP 445 on untrusted Wi-Fi.',
                    'remediation_cmd': 'Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true',
                    'cvss_score': 8.1,
                    'epss_score': 0.58,
                    'mitre_id': 'T1021.002',
                    'nist_control': 'PR.IR-1',
                    'cis_control': 'CIS v8 4.8',
                })

            elif pnum == 3389 or 'rdp' in svc or 'ms-wbt-server' in svc:
                add_finding({
                    'severity': 'High',
                    'category': 'Remote Access',
                    'title': 'Remote Desktop Protocol (RDP) Exposed (Port 3389)',
                    'description': 'Directly reachable RDP listeners are a primary target for credential stuffing, ransomware intrusion, and pre-auth exploits.',
                    'evidence': f'TCP/3389 open ({ver or "RDP"})',
                    'remediation': 'Place RDP behind VPN/Zero-Trust gateway, mandate Network Level Authentication (NLA), and enforce MFA + account lockout.',
                    'remediation_cmd': 'Set-ItemProperty -Path "HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" -Name "UserAuthentication" -Value 1',
                    'cvss_score': 8.0,
                    'epss_score': 0.64,
                    'mitre_id': 'T1021.001',
                    'nist_control': 'PR.AA-5',
                    'cis_control': 'CIS v8 4.8',
                })

            elif pnum in (3306, 5432, 1433, 27017, 6379, 9200):
                db_names = {
                    3306: 'MySQL', 5432: 'PostgreSQL', 1433: 'MS-SQL',
                    27017: 'MongoDB', 6379: 'Redis', 9200: 'Elasticsearch',
                }
                db_type = db_names.get(pnum, 'Database')
                is_crit = pnum in (27017, 6379, 9200)
                add_finding({
                    'severity': 'Critical' if is_crit else 'High',
                    'category': 'Data Exposure',
                    'title': f'Exposed {db_type} Database Listener (Port {pnum})',
                    'description': f'{db_type} socket is reachable over the network interface; unauthenticated defaults frequently expose sensitive records or enable RCE.',
                    'evidence': f'TCP/{pnum} open ({ver or db_type})',
                    'remediation': f'Bind {db_type} to loopback (127.0.0.1), mandate TLS + strong auth ACLs, and block external ingress on port {pnum}.',
                    'remediation_cmd': f'sudo ufw deny {pnum}/tcp  # Bind {db_type} to 127.0.0.1 in config',
                    'cvss_score': 9.1 if is_crit else 7.6,
                    'epss_score': 0.71 if is_crit else 0.31,
                    'mitre_id': 'T1190',
                    'nist_control': 'PR.DS-1',
                    'cis_control': 'CIS v8 3.3',
                })

            elif pnum == 1883:
                add_finding({
                    'severity': 'High',
                    'category': 'IoT Security',
                    'title': 'Unencrypted MQTT Broker Exposed (Port 1883)',
                    'description': 'Plaintext MQTT IoT telemetry brokers frequently allow anonymous topic subscription or device command spoofing.',
                    'evidence': f'TCP/1883 open ({ver or "mqtt"})',
                    'remediation': 'Upgrade to MQTTS (TCP/8883) with mutual TLS certificates and disable anonymous access.',
                    'remediation_cmd': 'allow_anonymous false  # mosquitto.conf + listener 8883 TLS',
                    'cvss_score': 7.4,
                    'epss_score': 0.25,
                    'mitre_id': 'T1040',
                    'nist_control': 'PR.DS-2',
                    'cis_control': 'CIS v8 12.2',
                })

            elif pnum == 554 or 'rtsp' in svc:
                add_finding({
                    'severity': 'Medium',
                    'category': 'IoT / CCTV Security',
                    'title': 'RTSP Camera Video Stream Exposed (Port 554)',
                    'description': 'IP camera RTSP streaming socket is reachable across the LAN; default credentials allow unauthorized video surveillance.',
                    'evidence': f'TCP/554 open ({ver or "rtsp"})',
                    'remediation': 'Isolate cameras onto a separate IoT VLAN, enforce strong unique passwords, and switch to RTSPS/encrypted streams.',
                    'remediation_cmd': 'VLAN isolation: block IoT VLAN -> Corporate LAN & WAN egress',
                    'cvss_score': 6.5,
                    'epss_score': 0.28,
                    'mitre_id': 'T1125',
                    'nist_control': 'PR.IR-1',
                    'cis_control': 'CIS v8 12.2',
                })

            elif pnum == 5900 or 'vnc' in svc:
                add_finding({
                    'severity': 'High',
                    'category': 'Remote Access',
                    'title': 'Exposed VNC Remote Screen Service (Port 5900)',
                    'description': 'VNC lacks strong encryption and often relies on short passwords vulnerable to rapid brute forcing.',
                    'evidence': f'TCP/5900 open ({ver or "vnc"})',
                    'remediation': 'Tunnel VNC exclusively over SSH/VPN and disable direct LAN listener binding.',
                    'remediation_cmd': 'ssh -L 5900:127.0.0.1:5900 user@host  # Bind VNC to localhost',
                    'cvss_score': 7.8,
                    'epss_score': 0.41,
                    'mitre_id': 'T1021.005',
                    'nist_control': 'PR.AA-5',
                    'cis_control': 'CIS v8 4.8',
                })

            elif pnum == 22 or 'ssh' in svc:
                add_finding({
                    'severity': 'Low',
                    'category': 'Hardening Check',
                    'title': 'Standard SSH Service Detected (Port 22)',
                    'description': 'SSH is open for remote administration. Verify key-based authentication and disable root password login.',
                    'evidence': f'TCP/22 open ({ver or "ssh"})',
                    'remediation': 'Enforce `PasswordAuthentication no`, `PermitRootLogin no`, and deploy fail2ban / rate limiting.',
                    'remediation_cmd': 'PermitRootLogin no\nPasswordAuthentication no\nAllowUsers admin',
                    'cvss_score': 3.1,
                    'epss_score': 0.08,
                    'mitre_id': 'T1021.004',
                    'nist_control': 'PR.AA-1',
                    'cis_control': 'CIS v8 4.1',
                })

            elif pnum == 135:
                add_finding({
                    'severity': 'Medium',
                    'category': 'Network Exposure',
                    'title': 'Windows RPC Endpoint Mapper Exposed (Port 135)',
                    'description': 'RPC Endpoint Mapper reveals available Windows internal services for lateral reconnaissance.',
                    'evidence': 'TCP/135 open (msrpc)',
                    'remediation': 'Filter port 135 via Windows Defender Firewall on Public/Guest Wi-Fi profiles.',
                    'remediation_cmd': 'New-NetFirewallRule -DisplayName "Block RPC Public" -Direction Inbound -LocalPort 135 -Protocol TCP -Profile Public -Action Block',
                    'cvss_score': 5.3,
                    'epss_score': 0.14,
                    'mitre_id': 'T1046',
                    'nist_control': 'PR.IR-1',
                    'cis_control': 'CIS v8 4.8',
                })

            elif pnum == 53:
                add_finding({
                    'severity': 'Low',
                    'category': 'Infrastructure Info',
                    'title': 'DNS Resolver Service Reachable (Port 53)',
                    'description': 'DNS listener is active on the host; verify recursion is restricted to authorized LAN clients to prevent DNS amplification.',
                    'evidence': f'TCP/53 open ({ver or "dns"})',
                    'remediation': 'Enable DNSSEC validation and restrict open recursion ACLs strictly to internal subnets.',
                    'remediation_cmd': 'allow-recursion { 192.168.0.0/16; 10.0.0.0/8; localhost; };',
                    'cvss_score': 3.7,
                    'epss_score': 0.09,
                    'mitre_id': 'T1071.004',
                    'nist_control': 'PR.IR-1',
                    'cis_control': 'CIS v8 9.2',
                })

            elif pnum == 2375:
                add_finding({
                    'severity': 'Critical',
                    'category': 'Container Escape',
                    'title': 'Unencrypted Docker Daemon API Exposed (Port 2375)',
                    'description': 'Unauthenticated Docker remote API grants immediate root-equivalent host takeover to any reachable client.',
                    'evidence': 'TCP/2375 open (Docker API)',
                    'remediation': 'Disable TCP 2375 immediately, use Unix socket or mTLS-authenticated TCP 2376 only.',
                    'remediation_cmd': 'sudo systemctl edit docker  # Remove -H tcp://0.0.0.0:2375',
                    'cvss_score': 9.8,
                    'epss_score': 0.91,
                    'is_kev': False,
                    'mitre_id': 'T1610',
                    'nist_control': 'PR.AA-5',
                    'cis_control': 'CIS v8 4.8',
                })

            # 2. TLS cryptographic audit findings
            tls_info = port.get('tls_info') or {}
            if tls_info.get('supported'):
                if tls_info.get('is_legacy_protocol'):
                    add_finding({
                        'severity': 'High',
                        'category': 'Cryptography',
                        'title': f"Deprecated TLS Protocol ({tls_info.get('protocol')}) on Port {pnum}",
                        'description': f"Service negotiates {tls_info.get('protocol')}, which is vulnerable to downgrade and padding-oracle attacks (POODLE/BEAST).",
                        'evidence': f"Negotiated: {tls_info.get('protocol')} / {tls_info.get('cipher')}",
                        'remediation': 'Disable SSLv3, TLS 1.0, and TLS 1.1. Enforce TLS 1.2 (AEAD) and TLS 1.3.',
                        'remediation_cmd': 'ssl_protocols TLSv1.2 TLSv1.3;  # nginx',
                        'cve_reference': 'CVE-2014-3566',
                        'cvss_score': 7.4,
                        'epss_score': 0.35,
                        'mitre_id': 'T1557',
                        'nist_control': 'PR.DS-2',
                        'cis_control': 'CIS v8 3.10',
                    })
                if tls_info.get('is_weak_cipher'):
                    add_finding({
                        'severity': 'Medium',
                        'category': 'Cryptography',
                        'title': f"Weak TLS Cipher Suite ({tls_info.get('cipher')}) on Port {pnum}",
                        'description': 'Weak or legacy block cipher suite weakens transport confidentiality.',
                        'evidence': f"Cipher: {tls_info.get('cipher')} ({tls_info.get('cipher_bits')}-bit)",
                        'remediation': 'Prefer ECDHE + AES-256-GCM or CHACHA20-POLY1305 suites with Perfect Forward Secrecy.',
                        'cve_reference': 'CVE-2016-2183',
                        'cvss_score': 5.3,
                        'epss_score': 0.14,
                        'mitre_id': 'T1040',
                        'nist_control': 'PR.DS-2',
                        'cis_control': 'CIS v8 3.10',
                    })
                if tls_info.get('is_expired'):
                    add_finding({
                        'severity': 'High',
                        'category': 'Cryptography',
                        'title': f'Expired TLS Certificate on Port {pnum}',
                        'description': 'Expired X.509 certificate breaks client trust validation and encourages click-through bypasses.',
                        'evidence': f"Expired at {tls_info.get('cert_expires_at')}",
                        'remediation': 'Renew TLS certificate immediately and automate rotation (e.g., ACME / certbot).',
                        'cvss_score': 6.5,
                        'epss_score': 0.10,
                        'mitre_id': 'T1557',
                        'nist_control': 'PR.DS-2',
                        'cis_control': 'CIS v8 3.10',
                    })
                elif tls_info.get('is_self_signed'):
                    add_finding({
                        'severity': 'Medium',
                        'category': 'Cryptography',
                        'title': f'Self-Signed TLS Certificate on Port {pnum}',
                        'description': 'Untrusted self-signed certificates prevent clients from verifying server identity, enabling MitM spoofing.',
                        'evidence': f"Subject: {tls_info.get('cert_subject') or 'untrusted self-signed'}",
                        'remediation': 'Deploy certificates signed by an internal enterprise CA or Let’s Encrypt ACME.',
                        'cvss_score': 5.0,
                        'epss_score': 0.08,
                        'mitre_id': 'T1557',
                        'nist_control': 'PR.DS-2',
                        'cis_control': 'CIS v8 3.10',
                    })

            # 3. HTTP security headers & exposed admin panel audit
            http_info = port.get('http_info') or {}
            if http_info.get('reachable'):
                if http_info.get('is_admin_panel') and pnum not in (443, 8443):
                    add_finding({
                        'severity': 'High',
                        'category': 'Management Exposure',
                        'title': f'Plaintext Web Admin Panel Exposed (Port {pnum})',
                        'description': f"Administrative web interface ('{http_info.get('title') or 'Login'}') is served over unencrypted HTTP.",
                        'evidence': f"Title: {http_info.get('title')} | Server: {http_info.get('server')}",
                        'remediation': 'Restrict management UI to a dedicated admin VLAN, enforce HTTPS-only with HSTS, and rotate default credentials.',
                        'cvss_score': 7.5,
                        'epss_score': 0.44,
                        'mitre_id': 'T1078',
                        'nist_control': 'PR.AA-5',
                        'cis_control': 'CIS v8 12.2',
                    })
                missing = http_info.get('missing_security_headers') or []
                if len(missing) >= 2:
                    add_finding({
                        'severity': 'Low',
                        'category': 'Web Hardening',
                        'title': f'Missing HTTP Security Headers on Port {pnum}',
                        'description': f"Response omits defensive browser headers: {', '.join(missing)}.",
                        'evidence': f"Missing: {', '.join(missing)}",
                        'remediation': 'Configure HSTS, Content-Security-Policy, X-Frame-Options, and X-Content-Type-Options headers.',
                        'cvss_score': 3.5,
                        'epss_score': 0.05,
                        'mitre_id': 'T1190',
                        'nist_control': 'PR.PS-2',
                        'cis_control': 'CIS v8 4.1',
                    })

            # 4. CVE / KEV Intelligence matching
            cve_matches = CVEIntelService.match_banner_local(svc, ver, banner)
            for cve in cve_matches:
                add_finding({
                    'severity': cve['severity'],
                    'category': 'Known CVE',
                    'title': f"{cve['id']}: {cve['title']}",
                    'description': cve['summary'],
                    'evidence': f"Matched banner on port {pnum}: {ver or banner or svc}",
                    'remediation': cve['remediation'],
                    'cve_reference': cve['id'],
                    'cvss_score': cve['cvss'],
                    'epss_score': cve['epss'],
                    'is_kev': cve['is_kev'],
                    'mitre_id': cve['mitre_id'],
                    'nist_control': cve['nist_control'],
                    'cis_control': cve['cis_control'],
                })

        # 5. Unencrypted HTTP without HTTPS
        if 80 in open_port_nums and 443 not in open_port_nums:
            add_finding({
                'severity': 'Medium',
                'category': 'Cleartext Service',
                'title': 'HTTP Web Server Exposed Without HTTPS TLS Encryption',
                'description': 'Web service responds on TCP/80 without a corresponding HTTPS listener on TCP/443.',
                'evidence': 'Port 80 open, Port 443 closed',
                'remediation': 'Install a valid TLS certificate, redirect HTTP (80) to HTTPS (443), and enable HSTS.',
                'cvss_score': 5.9,
                'epss_score': 0.16,
                'mitre_id': 'T1040',
                'nist_control': 'PR.DS-2',
                'cis_control': 'CIS v8 3.10',
            })

        return findings

    @staticmethod
    def calculate_device_risk_score(findings: list[Any]) -> int:
        """Non-linear diminishing-returns risk score (0–100) weighted by priority & KEV."""
        if not findings:
            return 0
        # Sort highest priority first so diminishing factor keeps scores meaningful
        scores = []
        for f in findings:
            if isinstance(f, dict):
                status = f.get('status', 'Open')
                if status in ('Remediated', 'Accepted Risk'):
                    continue
                p = f.get('priority_score') or compute_priority_score(
                    f.get('severity', 'Low'), f.get('cvss_score', 0), f.get('epss_score', 0), f.get('is_kev', False)
                )
            else:
                if getattr(f, 'status', 'Open') in ('Remediated', 'Accepted Risk'):
                    continue
                p = getattr(f, 'priority_score', 0) or compute_priority_score(
                    f.severity, f.cvss_score or 0, f.epss_score or 0, bool(f.is_kev)
                )
            scores.append(float(p))

        if not scores:
            return 0
        # Noisy-OR probability combination: 1 - prod(1 - p_i/100)
        # Ensures 4 low findings stay modest while KEV/Critical scales sharply toward 95–100 without instant saturation!
        survival = 1.0
        for p in sorted(scores, reverse=True)[:12]:
            scaled = max(0.03, min(0.88, (p / 100.0) * 0.65))
            survival *= (1.0 - scaled)
        return int(round(max(0.0, min(100.0, (1.0 - survival) * 100.0))))

    @staticmethod
    def calculate_scan_risk_score(devices: list[Any]) -> int:
        """Calculates overall scan risk score (0 = safest, 100 = highest risk)."""
        if not devices:
            return 0
        device_scores = [RiskEngine.calculate_device_risk_score(d.findings) for d in devices]
        active_scores = [s for s in device_scores if s > 0]
        if not active_scores:
            return 0
        max_dev = max(active_scores)
        avg_dev = sum(active_scores) / len(device_scores)
        combined = max_dev * 0.65 + avg_dev * 0.35
        return int(round(max(0.0, min(100.0, combined))))

    @staticmethod
    def compute_attack_graph_metrics(devices: list[Any]) -> dict[int, float]:
        """
        Builds a NetworkX topology graph linking Gateway -> LAN/VLAN peers -> lateral paths
        (via shared SMB/RDP/SSH/DB protocols) and returns normalized blast-radius centrality scores.
        """
        if not devices:
            return {}

        g = nx.Graph()
        g.add_node('__gateway__')
        gateway_ids = [d.id for d in devices if getattr(d, 'is_gateway', False)]
        pivot_ports = {22, 135, 139, 445, 3389, 5900, 3306, 5432, 6379, 27017, 2375}

        for d in devices:
            g.add_node(d.id)
            if d.is_gateway or not gateway_ids:
                g.add_edge('__gateway__', d.id, weight=1.0)
            else:
                g.add_edge(gateway_ids[0], d.id, weight=1.0)

        # Lateral reachability edges between devices exposing exploitable pivot services
        for i, d1 in enumerate(devices):
            p1 = {p.port_number for p in d1.ports}
            if not (p1 & pivot_ports):
                continue
            for d2 in devices[i + 1:]:
                p2 = {p.port_number for p in d2.ports}
                shared = p1 & p2 & pivot_ports
                if shared:
                    g.add_edge(d1.id, d2.id, weight=0.6)

        try:
            bc = nx.betweenness_centrality(g)
            deg = nx.degree_centrality(g)
        except Exception:
            return {d.id: 0.0 for d in devices}

        metrics: dict[int, float] = {}
        for d in devices:
            raw = bc.get(d.id, 0.0) * 0.55 + deg.get(d.id, 0.0) * 0.45
            metrics[d.id] = round(min(1.0, raw * 1.4), 3)
        return metrics


def aggregate_compliance_posture(findings: list[Any]) -> dict[str, Any]:
    """Maps findings into NIST CSF 2.0 functions, CIS Controls v8, and MITRE ATT&CK counts."""
    nist_functions = {
        'GV': {'label': 'Govern', 'issues': 0, 'critical': 0},
        'ID': {'label': 'Identify', 'issues': 0, 'critical': 0},
        'PR': {'label': 'Protect', 'issues': 0, 'critical': 0},
        'DE': {'label': 'Detect', 'issues': 0, 'critical': 0},
        'RS': {'label': 'Respond', 'issues': 0, 'critical': 0},
        'RC': {'label': 'Recover', 'issues': 0, 'critical': 0},
    }
    cis_controls: dict[str, dict[str, Any]] = {}
    mitre_techniques: dict[str, dict[str, Any]] = {}

    open_count = 0
    remediated_count = 0

    for f in findings:
        status = getattr(f, 'status', 'Open') if not isinstance(f, dict) else f.get('status', 'Open')
        if status == 'Remediated':
            remediated_count += 1
            continue
        if status == 'Accepted Risk':
            continue
        open_count += 1

        sev = getattr(f, 'severity', 'Low') if not isinstance(f, dict) else f.get('severity', 'Low')
        nist = (getattr(f, 'nist_control', '') if not isinstance(f, dict) else f.get('nist_control', '')) or 'PR.IR-1'
        cis = (getattr(f, 'cis_control', '') if not isinstance(f, dict) else f.get('cis_control', '')) or 'CIS v8 4.8'
        mitre = (getattr(f, 'mitre_id', '') if not isinstance(f, dict) else f.get('mitre_id', '')) or 'T1046'

        fn = nist.split('.')[0].upper()
        if fn in nist_functions:
            nist_functions[fn]['issues'] += 1
            if sev == 'Critical':
                nist_functions[fn]['critical'] += 1

        cis_entry = cis_controls.setdefault(cis, {'control': cis, 'issues': 0, 'critical': 0, 'high': 0})
        cis_entry['issues'] += 1
        if sev == 'Critical':
            cis_entry['critical'] += 1
        elif sev == 'High':
            cis_entry['high'] += 1

        mt_entry = mitre_techniques.setdefault(mitre, {'id': mitre, 'issues': 0, 'severity': sev})
        mt_entry['issues'] += 1

    # Compute compliance score per NIST function (100 - weighted deductions)
    for fn_data in nist_functions.values():
        penalty = fn_data['critical'] * 22 + (fn_data['issues'] - fn_data['critical']) * 9
        fn_data['score'] = max(15, 100 - penalty)

    overall_compliance = int(round(sum(v['score'] for v in nist_functions.values()) / len(nist_functions)))
    return {
        'overall_compliance_score': overall_compliance,
        'open_findings': open_count,
        'remediated_findings': remediated_count,
        'nist': nist_functions,
        'cis': sorted(cis_controls.values(), key=lambda x: (-x['critical'], -x['issues'])),
        'mitre': sorted(mitre_techniques.values(), key=lambda x: -x['issues']),
    }
