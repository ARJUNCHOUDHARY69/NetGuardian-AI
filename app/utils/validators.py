"""Strict input validation helpers for subnets, hosts, passwords, and API inputs."""

from __future__ import annotations

import ipaddress
import re

EMAIL_RE = re.compile(r'^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$')
MAC_RE = re.compile(r'^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$')
USERNAME_RE = re.compile(r'^[A-Za-z0-9_.\-]{3,40}$')

VALID_SCAN_DEPTHS = {'fast', 'comprehensive', 'vulnerability', 'discovery'}
VALID_FINDING_STATUSES = {'Open', 'In Progress', 'Remediated', 'Accepted Risk'}


def validate_target_subnet(target: str, allow_public_cidr: bool = False) -> tuple[bool, str]:
    """
    Validates an IPv4/IPv6 address or CIDR subnet for authorized defensive auditing.
    Returns (is_valid, sanitized_target_or_error_message).
    """
    if not target or not isinstance(target, str):
        return False, 'Target input cannot be empty.'

    cleaned = target.strip()
    if len(cleaned) > 64:
        return False, 'Target string is too long.'

    # Reject shell metacharacters defensively
    if any(ch in cleaned for ch in (';', '&', '|', '`', '$', '(', ')', '<', '>', ' ', '\n', '\r')):
        return False, 'Invalid characters detected in target input.'

    # Single IP address
    try:
        ip = ipaddress.ip_address(cleaned)
        if ip.is_multicast or ip.is_unspecified:
            return False, f'Multicast or unspecified address is not a valid audit target: {ip}.'
        return True, str(ip)
    except ValueError:
        pass

    # CIDR subnet
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
        if isinstance(net, ipaddress.IPv4Network) and net.prefixlen < 22:
            return False, 'IPv4 subnet mask too wide (minimum prefix is /22, max 1022 addresses, for safe local auditing).'
        if isinstance(net, ipaddress.IPv6Network) and net.prefixlen < 120:
            return False, 'IPv6 subnet mask too wide (minimum prefix is /120 for safe local auditing).'
        if not allow_public_cidr and not (net.is_private or net.is_loopback or net.is_link_local):
            return False, (
                'Public CIDR ranges are blocked by default policy for ethical safety. '
                'Use a private RFC1918/loopback subnet (e.g., 192.168.1.0/24, 10.0.0.0/24, 127.0.0.1).'
            )
        return True, str(net)
    except ValueError:
        return False, f"Invalid IP address or CIDR subnet format: '{cleaned}'."


def validate_mac(mac: str | None) -> tuple[bool, str]:
    if not mac or not isinstance(mac, str):
        return False, 'MAC address is required.'
    cleaned = mac.strip().lower().replace('-', ':')
    if not MAC_RE.match(cleaned):
        return False, f"Invalid MAC/BSSID format: '{mac}'."
    return True, cleaned


def normalize_mac(mac: str | None) -> str:
    if not mac:
        return 'N/A'
    cleaned = mac.strip().lower().replace('-', ':')
    return cleaned if MAC_RE.match(cleaned) else 'N/A'


def is_locally_administered_mac(mac: str | None) -> bool:
    """Checks IEEE U/L bit (second least-significant bit of first octet) for randomized MACs."""
    norm = normalize_mac(mac)
    if norm == 'N/A':
        return False
    try:
        first_octet = int(norm.split(':')[0], 16)
        return bool(first_octet & 0x02)
    except ValueError:
        return False


def validate_username(username: str) -> tuple[bool, str]:
    if not username or not USERNAME_RE.match(username.strip()):
        return False, 'Username must be 3-40 characters (letters, numbers, _, ., -).'
    return True, username.strip()


def validate_email(email: str) -> tuple[bool, str]:
    cleaned = (email or '').strip().lower()
    if not EMAIL_RE.match(cleaned) or len(cleaned) > 120:
        return False, 'Please provide a valid email address.'
    return True, cleaned


def validate_password(password: str) -> tuple[bool, str]:
    if not password or len(password) < 8:
        return False, 'Password must be at least 8 characters long.'
    has_letter = any(c.isalpha() for c in password)
    has_digit = any(c.isdigit() for c in password)
    if not (has_letter and has_digit):
        return False, 'Password must contain both letters and numbers.'
    return True, password
