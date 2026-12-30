"""Cryptographic TLS/SSL handshake auditor and HTTP security header inspector."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any

WEAK_CIPHER_TOKENS = ('RC4', 'DES', '3DES', 'NULL', 'EXPORT', 'MD5', 'ANON', 'ADH', 'AECDH')


def audit_tls_endpoint(host: str, port: int = 443, timeout: float = 2.0) -> dict[str, Any]:
    """
    Performs a non-intrusive TLS handshake inspection:
    - Negotiated protocol version (flags TLS 1.0/1.1)
    - Cipher suite & forward secrecy check
    - Certificate validity, expiry days, self-signed heuristic, subject/issuer
    """
    result: dict[str, Any] = {
        'supported': False,
        'host': host,
        'port': port,
        'protocol': None,
        'cipher': None,
        'cipher_bits': None,
        'is_weak_cipher': False,
        'is_legacy_protocol': False,
        'has_pfs': False,
        'cert_subject': None,
        'cert_issuer': None,
        'cert_expires_at': None,
        'days_until_expiry': None,
        'is_expired': False,
        'is_expiring_soon': False,
        'is_self_signed': False,
        'issues': [],
    }

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # Inspect even self-signed/expired LAN certs safely

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                result['supported'] = True
                proto = ssock.version() or ''
                result['protocol'] = proto
                if proto in ('SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1'):
                    result['is_legacy_protocol'] = True
                    result['issues'].append(f'Deprecated protocol negotiated: {proto}')

                cipher_info = ssock.cipher()
                if cipher_info:
                    cname, _, bits = cipher_info
                    result['cipher'] = cname
                    result['cipher_bits'] = bits
                    upper_c = cname.upper()
                    if any(tok in upper_c for tok in WEAK_CIPHER_TOKENS) or (bits and bits < 128):
                        result['is_weak_cipher'] = True
                        result['issues'].append(f'Weak cipher suite detected: {cname} ({bits}-bit)')
                    result['has_pfs'] = ('ECDHE' in upper_c) or ('DHE' in upper_c) or (proto == 'TLSv1.3')
                    if not result['has_pfs']:
                        result['issues'].append(f'Cipher lacks Perfect Forward Secrecy: {cname}')

                # Parse DER certificate safely using ssl._ssl._test_decode_cert?
                # Better: obtain peer cert dict via verified attempt or fallback to DER parsing via cryptography/asn1
                der = ssock.getpeercert(binary_form=True)
                if der:
                    _extract_basic_cert_metadata(host, port, timeout, result)
    except Exception as exc:
        result['error'] = str(exc)[:120]

    return result


def _extract_basic_cert_metadata(host: str, port: int, timeout: float, result: dict[str, Any]) -> None:
    """Attempts standard verified handshake to decode X.509 fields without external deps."""
    ctx_verify = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx_verify.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                if cert:
                    subj = dict(x[0] for x in cert.get('subject', ()))
                    iss = dict(x[0] for x in cert.get('issuer', ()))
                    result['cert_subject'] = subj.get('commonName')
                    result['cert_issuer'] = iss.get('commonName') or iss.get('organizationName')
                    result['is_self_signed'] = (subj == iss and bool(subj))
                    not_after = cert.get('notAfter')
                    if not_after:
                        exp = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
                        result['cert_expires_at'] = exp.isoformat()
                        days = (exp - datetime.now(timezone.utc)).days
                        result['days_until_expiry'] = days
                        if days < 0:
                            result['is_expired'] = True
                            result['issues'].append(f'Certificate expired {abs(days)} days ago')
                        elif days < 30:
                            result['is_expiring_soon'] = True
                            result['issues'].append(f'Certificate expires soon ({days} days left)')
    except ssl.SSLCertVerificationError as exc:
        msg = str(exc)
        if 'self-signed' in msg.lower() or 'self signed' in msg.lower():
            result['is_self_signed'] = True
            result['issues'].append('Self-signed TLS certificate (untrusted CA chain)')
        elif 'expired' in msg.lower():
            result['is_expired'] = True
            result['issues'].append('TLS certificate has expired')
        elif 'hostname' in msg.lower():
            result['issues'].append('TLS certificate hostname/SAN mismatch')
        else:
            result['issues'].append(f'Untrusted TLS certificate: {msg[:90]}')
    except Exception:
        pass


def audit_http_headers(host: str, port: int = 80, use_tls: bool = False, timeout: float = 2.0) -> dict[str, Any]:
    """Probes HTTP/HTTPS headers to detect missing security headers and banner disclosure."""
    result: dict[str, Any] = {
        'reachable': False,
        'status_line': None,
        'server': None,
        'powered_by': None,
        'title': None,
        'headers': {},
        'missing_security_headers': [],
        'is_admin_panel': False,
        'insecure_cookie': False,
    }
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = ctx.wrap_socket(raw, server_hostname=host)
        else:
            conn = raw

        req = (
            f'GET / HTTP/1.1\r\n'
            f'Host: {host}\r\n'
            f'User-Agent: NetGuardianAI-Auditor/2.0\r\n'
            f'Connection: close\r\n\r\n'
        ).encode('ascii', errors='ignore')
        conn.settimeout(timeout)
        conn.sendall(req)

        chunks = []
        total = 0
        while total < 8192:
            data = conn.recv(2048)
            if not data:
                break
            chunks.append(data)
            total += len(data)
        conn.close()

        raw_resp = b''.join(chunks).decode('utf-8', errors='ignore')
        if not raw_resp:
            return result

        head, _, body = raw_resp.partition('\r\n\r\n')
        lines = head.splitlines()
        if lines:
            result['reachable'] = True
            result['status_line'] = lines[0][:80]

        hdrs: dict[str, str] = {}
        for line in lines[1:]:
            if ':' in line:
                k, v = line.split(':', 1)
                hdrs[k.strip().lower()] = v.strip()

        result['headers'] = {k: v[:120] for k, v in list(hdrs.items())[:20]}
        result['server'] = hdrs.get('server')
        result['powered_by'] = hdrs.get('x-powered-by')

        # Check title for router/camera/admin panel signatures
        lower_body = body.lower()
        import re
        tm = re.search(r'<title[^>]*>(.*?)</title>', body, re.IGNORECASE | re.DOTALL)
        if tm:
            result['title'] = ' '.join(tm.group(1).split())[:100]
        admin_keywords = ('router', 'login', 'admin', 'webfig', 'mikrotik', 'd-link', 'tp-link', 'netgear', 'hikvision', 'openwrt', 'luci', 'dd-wrt', 'phpmyadmin', 'jenkins', 'grafana')
        if any(kw in (result['title'] or '').lower() or kw in lower_body[:800] for kw in admin_keywords):
            result['is_admin_panel'] = True

        # Missing security headers
        required = [
            ('x-content-type-options', 'X-Content-Type-Options'),
            ('x-frame-options', 'X-Frame-Options'),
            ('content-security-policy', 'Content-Security-Policy'),
        ]
        if use_tls:
            required.append(('strict-transport-security', 'Strict-Transport-Security (HSTS)'))
        for key, label in required:
            if key not in hdrs:
                result['missing_security_headers'].append(label)

        set_cookie = hdrs.get('set-cookie', '').lower()
        if set_cookie and ('httponly' not in set_cookie or (use_tls and 'secure' not in set_cookie)):
            result['insecure_cookie'] = True
    except Exception:
        pass
    return result
