"""CVE, CVSS v3.1, EPSS, and CISA KEV vulnerability intelligence engine."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any

import requests

logger = logging.getLogger('CVEIntel')

# Curated offline vulnerability intelligence catalog mapped to service/banner signatures.
# Every entry uses real, well-known historical CVEs, realistic CVSS/EPSS/KEV flags,
# MITRE ATT&CK technique IDs, and CIS/NIST compliance references.
LOCAL_CVE_CATALOG: list[dict[str, Any]] = [
    {
        'id': 'CVE-2021-41773',
        'match_keywords': ['apache/2.4.49', 'apache 2.4.49'],
        'product': 'Apache HTTP Server 2.4.49',
        'cvss': 7.5,
        'epss': 0.94,
        'is_kev': True,
        'severity': 'Critical',
        'title': 'Apache HTTP Server Path Traversal & RCE',
        'summary': 'Path traversal flaw in Apache 2.4.49 allows unauthenticated attackers to read arbitrary files and execute commands when CGI is enabled.',
        'remediation': 'Upgrade Apache HTTP Server immediately to 2.4.51+ (latest supported 2.4.x release) and restrict directory permissions.',
        'mitre_id': 'T1190',
        'nist_control': 'ID.RA-1',
        'cis_control': 'CIS v8 7.1',
    },
    {
        'id': 'CVE-2021-42013',
        'match_keywords': ['apache/2.4.50', 'apache 2.4.50'],
        'product': 'Apache HTTP Server 2.4.50',
        'cvss': 9.8,
        'epss': 0.94,
        'is_kev': True,
        'severity': 'Critical',
        'title': 'Apache HTTP Server Incomplete Path Traversal Fix (RCE)',
        'summary': 'Double-encoding bypass against CVE-2021-41773 fix enables unauthenticated remote code execution on Apache 2.4.50.',
        'remediation': 'Upgrade Apache HTTP Server to 2.4.51+ immediately and audit webroot access logs for exploitation attempts.',
        'mitre_id': 'T1190',
        'nist_control': 'ID.RA-1',
        'cis_control': 'CIS v8 7.1',
    },
    {
        'id': 'CVE-2024-6387',
        'match_keywords': ['openssh_8.5', 'openssh_8.6', 'openssh_8.7', 'openssh_8.8', 'openssh_8.9', 'openssh_9.0', 'openssh_9.1', 'openssh_9.2', 'openssh_9.3', 'openssh_9.4', 'openssh_9.5', 'openssh_9.6', 'openssh_9.7', 'openssh 8.', 'openssh 9.'],
        'product': 'OpenSSH (regreSSHion)',
        'cvss': 8.1,
        'epss': 0.62,
        'is_kev': False,
        'severity': 'High',
        'title': 'OpenSSH regreSSHion Signal Handler Race Condition',
        'summary': 'Unauthenticated remote code execution race condition affecting glibc-based Linux OpenSSH servers (8.5p1–9.7p1).',
        'remediation': 'Upgrade OpenSSH to 9.8p1+ (or vendor-patched package). Set LoginGraceTime 0 as temporary mitigation if upgrade is delayed.',
        'mitre_id': 'T1190',
        'nist_control': 'PR.PS-2',
        'cis_control': 'CIS v8 7.2',
    },
    {
        'id': 'CVE-2017-0144',
        'match_keywords': ['smbv1', 'smb 1', 'windows server 2008', 'windows 7'],
        'product': 'Microsoft SMBv1 (EternalBlue)',
        'cvss': 9.8,
        'epss': 0.97,
        'is_kev': True,
        'severity': 'Critical',
        'title': 'SMBv1 Remote Code Execution (EternalBlue)',
        'summary': 'Actively exploited SMBv1 flaw used by WannaCry and NotPetya ransomware families for wormable lateral movement.',
        'remediation': 'Disable SMBv1 across all Windows hosts, apply MS17-010, block TCP 445 at network boundaries, and enable SMB signing.',
        'mitre_id': 'T1210',
        'nist_control': 'PR.IR-1',
        'cis_control': 'CIS v8 4.8',
    },
    {
        'id': 'CVE-2019-0708',
        'match_keywords': ['bluekeep', 'windows server 2008 r2', 'windows 7 rdp'],
        'product': 'Microsoft RDP (BlueKeep)',
        'cvss': 9.8,
        'epss': 0.96,
        'is_kev': True,
        'severity': 'Critical',
        'title': 'Legacy Windows RDP Pre-Auth RCE (BlueKeep)',
        'summary': 'Pre-authentication wormable remote code execution vulnerability affecting legacy unpatched Remote Desktop Services.',
        'remediation': 'Enable Network Level Authentication (NLA), apply security patches, and restrict RDP behind Zero-Trust VPN / MFA.',
        'mitre_id': 'T1021.001',
        'nist_control': 'PR.AA-5',
        'cis_control': 'CIS v8 4.8',
    },
    {
        'id': 'CVE-2022-0543',
        'match_keywords': ['redis 5.', 'redis 6.0', 'redis 6.2.'],
        'product': 'Redis (Debian/Ubuntu Lua Sandbox)',
        'cvss': 10.0,
        'epss': 0.91,
        'is_kev': True,
        'severity': 'Critical',
        'title': 'Redis Lua Sandbox Escape RCE',
        'summary': 'Improper Lua packaging allows attackers reaching exposed Redis ports to escape the sandbox and execute arbitrary OS commands.',
        'remediation': 'Bind Redis strictly to 127.0.0.1, enable requirepass/ACL authentication + TLS, and upgrade to patched Redis releases.',
        'mitre_id': 'T1190',
        'nist_control': 'PR.DS-2',
        'cis_control': 'CIS v8 4.8',
    },
    {
        'id': 'CVE-2011-2523',
        'match_keywords': ['vsftpd 2.3.4'],
        'product': 'vsftpd 2.3.4',
        'cvss': 9.8,
        'epss': 0.89,
        'is_kev': False,
        'severity': 'Critical',
        'title': 'vsftpd 2.3.4 Backdoor Command Execution',
        'summary': 'Compromised vsftpd 2.3.4 binary opens an unauthenticated root command shell upon specific username characters.',
        'remediation': 'Remove vsftpd 2.3.4 immediately and migrate file transfers to hardened SFTP over SSH.',
        'mitre_id': 'T1190',
        'nist_control': 'PR.PS-5',
        'cis_control': 'CIS v8 7.1',
    },
    {
        'id': 'CVE-2018-14847',
        'match_keywords': ['mikrotik', 'routeros 6.'],
        'product': 'MikroTik RouterOS',
        'cvss': 9.1,
        'epss': 0.93,
        'is_kev': True,
        'severity': 'Critical',
        'title': 'MikroTik RouterOS WinBox Arbitrary File Read',
        'summary': 'WinBox path traversal allows unauthenticated remote retrieval of user credential databases on older RouterOS builds.',
        'remediation': 'Upgrade RouterOS to the latest v7/LTS release, rotate all admin passwords, and restrict WinBox/WebFig to management VLAN.',
        'mitre_id': 'T1190',
        'nist_control': 'PR.AA-1',
        'cis_control': 'CIS v8 12.2',
    },
    {
        'id': 'CVE-2023-20198',
        'match_keywords': ['cisco ios xe', 'cisco-ios-xe'],
        'product': 'Cisco IOS XE Web UI',
        'cvss': 10.0,
        'epss': 0.97,
        'is_kev': True,
        'severity': 'Critical',
        'title': 'Cisco IOS XE Web UI Privilege Escalation',
        'summary': 'Exposed HTTP/HTTPS management interface allows creation of rogue privilege-15 administrator accounts.',
        'remediation': 'Disable HTTP/HTTPS server on untrusted interfaces (`no ip http server`) and apply Cisco emergency patches.',
        'mitre_id': 'T1078',
        'nist_control': 'PR.AA-5',
        'cis_control': 'CIS v8 12.1',
    },
    {
        'id': 'CVE-2021-36260',
        'match_keywords': ['hikvision'],
        'product': 'Hikvision IP Cameras',
        'cvss': 9.8,
        'epss': 0.94,
        'is_kev': True,
        'severity': 'Critical',
        'title': 'Hikvision Web Server Command Injection',
        'summary': 'Insufficient input validation in camera web server enables unauthenticated remote code execution via crafted XML messages.',
        'remediation': 'Isolate IP cameras on a dedicated IoT/CCTV VLAN with no internet access and update firmware to latest vendor build.',
        'mitre_id': 'T1190',
        'nist_control': 'PR.IR-1',
        'cis_control': 'CIS v8 12.2',
    },
    {
        'id': 'CVE-2014-0160',
        'match_keywords': ['openssl 1.0.1', 'openssl/1.0.1'],
        'product': 'OpenSSL 1.0.1 (Heartbleed)',
        'cvss': 7.5,
        'epss': 0.92,
        'is_kev': True,
        'severity': 'Critical',
        'title': 'OpenSSL TLS Heartbeat Memory Disclosure (Heartbleed)',
        'summary': 'Out-of-bounds read in TLS heartbeat extension leaks private keys, session tokens, and passwords from server memory.',
        'remediation': 'Upgrade OpenSSL to 3.x (or supported distro release), revoke affected certificates, and rotate all session secrets.',
        'mitre_id': 'T1040',
        'nist_control': 'PR.DS-2',
        'cis_control': 'CIS v8 3.10',
    },
    {
        'id': 'CVE-2023-44487',
        'match_keywords': ['nginx/1.18', 'nginx/1.20', 'nginx/1.22', 'nginx/1.24'],
        'product': 'nginx HTTP/2 (Rapid Reset)',
        'cvss': 7.5,
        'epss': 0.87,
        'is_kev': True,
        'severity': 'High',
        'title': 'HTTP/2 Rapid Reset Denial of Service',
        'summary': 'Abuse of HTTP/2 stream cancellation frames enables severe resource exhaustion and availability outages.',
        'remediation': 'Update nginx to 1.25.3+ (or vendor backport) and apply rate limiting / keepalive_requests tuning.',
        'mitre_id': 'T1498',
        'nist_control': 'PR.IR-4',
        'cis_control': 'CIS v8 7.2',
    },
    {
        'id': 'CVE-2022-22965',
        'match_keywords': ['spring', 'tomcat/9.0.5', 'tomcat/9.0.4'],
        'product': 'Apache Tomcat / Spring Core (Spring4Shell)',
        'cvss': 9.8,
        'epss': 0.94,
        'is_kev': True,
        'severity': 'Critical',
        'title': 'Spring Framework ClassLoader Manipulation (Spring4Shell)',
        'summary': 'Data binding vulnerability on JDK 9+ Tomcat deployments enables unauthenticated remote code execution.',
        'remediation': 'Upgrade Spring Framework to 5.3.18+/5.2.20+ and Tomcat to a current patched version.',
        'mitre_id': 'T1190',
        'nist_control': 'PR.PS-2',
        'cis_control': 'CIS v8 7.1',
    },
    {
        'id': 'CVE-2023-38408',
        'match_keywords': ['openssh_7.', 'openssh 7.', 'openssh_6.', 'openssh_8.0', 'openssh_8.1', 'openssh_8.2', 'openssh_8.3', 'openssh_8.4'],
        'product': 'OpenSSH Legacy (< 9.3p2)',
        'cvss': 9.8,
        'epss': 0.45,
        'is_kev': False,
        'severity': 'High',
        'title': 'OpenSSH Forwarded ssh-agent PKCS#11 RCE',
        'summary': 'Untrusted PKCS#11 library loading via forwarded ssh-agent can lead to remote code execution on older OpenSSH builds.',
        'remediation': 'Upgrade OpenSSH to 9.3p2+ (preferably 9.8p1+) and disable agent forwarding (`ForwardAgent no`).',
        'mitre_id': 'T1021.004',
        'nist_control': 'PR.AA-5',
        'cis_control': 'CIS v8 7.2',
    },
    {
        'id': 'CVE-2020-11984',
        'match_keywords': ['apache/2.4.3', 'apache/2.4.41', 'apache/2.4.43'],
        'product': 'Apache HTTP Server (mod_proxy_uwsgi)',
        'cvss': 9.8,
        'epss': 0.56,
        'is_kev': False,
        'severity': 'High',
        'title': 'Apache mod_proxy_uwsgi Buffer Overflow',
        'summary': 'Legacy Apache 2.4.x series contains known memory corruption flaws when proxying untrusted requests.',
        'remediation': 'Upgrade Apache HTTP Server to the latest 2.4.x release and disable unused Apache modules.',
        'mitre_id': 'T1190',
        'nist_control': 'PR.PS-2',
        'cis_control': 'CIS v8 7.2',
    },
    {
        'id': 'CVE-2016-2183',
        'match_keywords': ['3des', 'sweet32', 'des-cbc3'],
        'product': 'TLS 3DES Cipher (SWEET32)',
        'cvss': 5.3,
        'epss': 0.14,
        'is_kev': False,
        'severity': 'Medium',
        'title': 'SWEET32 Birthday Attack on 64-bit Block Ciphers',
        'summary': 'Legacy 64-bit block ciphers (3DES/Blowfish) expose long-lived TLS sessions to plaintext recovery via birthday collisions.',
        'remediation': 'Disable 3DES/CBC ciphers and enforce modern AEAD suites (AES-GCM, ChaCha20-Poly1305) with TLS 1.2/1.3.',
        'mitre_id': 'T1040',
        'nist_control': 'PR.DS-2',
        'cis_control': 'CIS v8 3.10',
    },
]


class CVEIntelService:
    """Correlates discovered service banners with CVEs, CVSS, EPSS, and CISA KEV."""

    @staticmethod
    def match_banner_local(service_name: str, service_version: str, banner: str = '') -> list[dict[str, Any]]:
        """Matches a service/version/banner string against the offline curated CVE catalog."""
        haystack = f'{service_name} {service_version} {banner}'.lower().strip()
        if not haystack:
            return []

        matches: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for entry in LOCAL_CVE_CATALOG:
            if any(kw in haystack for kw in entry['match_keywords']):
                if entry['id'] not in seen_ids:
                    seen_ids.add(entry['id'])
                    matches.append(dict(entry))
        return matches

    @staticmethod
    def get_catalog() -> list[dict[str, Any]]:
        """Returns the curated CVE/KEV catalog sorted by priority (KEV first, then CVSS*EPSS)."""
        return sorted(
            LOCAL_CVE_CATALOG,
            key=lambda e: (not e['is_kev'], -(e['cvss'] * max(0.1, e['epss']))),
        )

    @staticmethod
    def lookup_online(query: str, nvd_api_key: str = '', db_session=None) -> dict[str, Any]:
        """
        Queries CIRCL Vulnerability-Lookup or NVD API 2.0 with local SQLite caching.
        Gracefully degrades to local catalog when offline or rate-limited.
        """
        cleaned = (query or '').strip()
        if not cleaned or len(cleaned) > 100:
            return {'source': 'none', 'query': cleaned, 'results': [], 'error': 'Invalid query.'}

        query_key = cleaned.lower()

        # Check local SQLite cache (24h TTL)
        if db_session is not None:
            try:
                from app.models.cve_cache import CVECache
                cached = CVECache.query.filter_by(query_key=query_key).first()
                if cached:
                    age = datetime.now(timezone.utc) - (
                        cached.fetched_at if cached.fetched_at.tzinfo else cached.fetched_at.replace(tzinfo=timezone.utc)
                    )
                    if age < timedelta(hours=24):
                        return json.loads(cached.payload_json)
            except Exception:
                pass

        # 1. Exact CVE ID lookup via CIRCL Vulnerability-Lookup (free, no key)
        if re.match(r'^CVE-\d{4}-\d{4,7}$', cleaned, re.IGNORECASE):
            try:
                resp = requests.get(
                    f'https://vulnerability.circl.lu/api/vulnerability/{cleaned.upper()}',
                    timeout=5,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    payload = {
                        'source': 'circl',
                        'query': cleaned.upper(),
                        'results': [{
                            'id': data.get('id', cleaned.upper()),
                            'summary': (data.get('summary') or data.get('details') or '')[:500],
                            'cvss': data.get('cvss') or data.get('cvss3') or None,
                            'published': data.get('Published') or data.get('published'),
                        }],
                    }
                    CVEIntelService._save_cache(db_session, query_key, 'circl', payload)
                    return payload
            except Exception as exc:
                logger.debug(f'CIRCL lookup failed: {exc}')

        # 2. Keyword lookup via NVD API 2.0
        try:
            headers = {'apiKey': nvd_api_key} if nvd_api_key else {}
            resp = requests.get(
                'https://services.nvd.nist.gov/rest/json/cves/2.0',
                params={'keywordSearch': cleaned, 'resultsPerPage': 8},
                headers=headers,
                timeout=6,
            )
            if resp.status_code == 200:
                vulns = resp.json().get('vulnerabilities', [])
                results = []
                for item in vulns:
                    cve = item.get('cve', {})
                    cve_id = cve.get('id', 'N/A')
                    descs = cve.get('descriptions', [])
                    summary = next((d.get('value') for d in descs if d.get('lang') == 'en'), '')
                    metrics = cve.get('metrics', {})
                    cvss_score = None
                    for key in ('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
                        if key in metrics and metrics[key]:
                            cvss_score = metrics[key][0].get('cvssData', {}).get('baseScore')
                            break
                    results.append({
                        'id': cve_id,
                        'summary': summary[:400],
                        'cvss': cvss_score,
                        'published': cve.get('published'),
                    })
                payload = {'source': 'nvd', 'query': cleaned, 'results': results}
                CVEIntelService._save_cache(db_session, query_key, 'nvd', payload)
                return payload
        except Exception as exc:
            logger.debug(f'NVD lookup failed: {exc}')

        # 3. Offline fallback to local catalog
        local_hits = [
            {
                'id': e['id'],
                'summary': e['summary'],
                'cvss': e['cvss'],
                'epss': e['epss'],
                'is_kev': e['is_kev'],
                'product': e['product'],
                'remediation': e['remediation'],
            }
            for e in LOCAL_CVE_CATALOG
            if query_key in e['id'].lower()
            or query_key in e['product'].lower()
            or query_key in e['title'].lower()
            or any(query_key in kw for kw in e['match_keywords'])
        ]
        return {'source': 'local_catalog', 'query': cleaned, 'results': local_hits}

    @staticmethod
    def _save_cache(db_session, query_key: str, source: str, payload: dict[str, Any]) -> None:
        if db_session is None:
            return
        try:
            from app.models.cve_cache import CVECache
            existing = CVECache.query.filter_by(query_key=query_key).first()
            encoded = json.dumps(payload)
            if existing:
                existing.source = source
                existing.payload_json = encoded
                existing.fetched_at = datetime.now(timezone.utc)
            else:
                db_session.add(CVECache(query_key=query_key, source=source, payload_json=encoded))
            db_session.commit()
        except Exception:
            try:
                db_session.rollback()
            except Exception:
                pass
