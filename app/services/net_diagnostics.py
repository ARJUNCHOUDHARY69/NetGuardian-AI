"""Local host network diagnostics: adapters, gateway, DNS/DoH, ARP integrity, latency pipeline."""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import ssl
import subprocess
import time
from typing import Any

import psutil

from app.services.oui_database import lookup_mac_vendor
from app.utils.validators import normalize_mac

VIRTUAL_KEYWORDS = ('vmware', 'vmnet', 'virtualbox', 'host-only', 'hyper-v', 'tailscale', 'loopback', 'wi-fi direct', 'bluetooth', 'docker', 'veth', 'wsl')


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


def get_network_interfaces() -> list[dict[str, Any]]:
    """Lists IPv4 host interfaces distinguishing real LAN/Wi-Fi adapters from virtual tunnels."""
    interfaces: list[dict[str, Any]] = []
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    gateways = get_default_gateways()

    for name, addr_list in addrs.items():
        ipv4 = None
        netmask = None
        mac = 'N/A'
        for a in addr_list:
            if a.family == socket.AF_INET and not a.address.startswith('127.'):
                ipv4 = a.address
                netmask = a.netmask
            elif getattr(psutil, 'AF_LINK', None) == a.family or a.family == -1:
                if a.address:
                    mac = normalize_mac(a.address)

        if not ipv4 or not netmask:
            continue

        is_virtual = (
            any(kw in name.lower() for kw in VIRTUAL_KEYWORDS)
            or ipv4.startswith('169.254.')
            or mac.startswith(('0a:00:27', '08:00:27', '00:50:56', '00:0c:29', '00:15:5d', '02:42:ac'))
        )
        try:
            network = ipaddress.IPv4Network(f'{ipv4}/{netmask}', strict=False)
            cidr = str(network)
            prefix = network.prefixlen
        except ValueError:
            cidr = f'{ipv4}/24'
            prefix = 24

        st = stats.get(name)
        is_up = bool(st.isup) if st else True
        speed = st.speed if st else 0
        gw = gateways.get(ipv4) or gateways.get('default_ip_for_' + name)

        interfaces.append({
            'name': name,
            'ipv4': ipv4,
            'netmask': netmask,
            'cidr': cidr,
            'prefixlen': prefix,
            'mac': mac,
            'vendor': lookup_mac_vendor(mac),
            'is_up': is_up,
            'speed_mbps': speed,
            'is_virtual': is_virtual,
            'gateway': gw,
            'recommended': (not is_virtual) and is_up and prefix >= 22,
        })

    # Prefer active non-virtual interfaces with a default gateway first
    interfaces.sort(key=lambda x: (not x['recommended'], not bool(x['gateway']), x['is_virtual'], x['name']))
    return interfaces


def get_default_gateways() -> dict[str, str]:
    """Extracts IPv4 default gateway -> interface IP mapping."""
    mapping: dict[str, str] = {}
    system = platform.system()
    if system == 'Windows':
        out = _run_cmd(['route', 'print', '-4'])
        for line in out.splitlines():
            m = re.match(r'\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)', line)
            if m:
                gw_ip, iface_ip = m.group(1), m.group(2)
                mapping[iface_ip] = gw_ip
                mapping.setdefault('primary', gw_ip)
    else:
        out = _run_cmd(['ip', 'route', 'show', 'default'])
        for line in out.splitlines():
            m = re.search(r'default via (\d+\.\d+\.\d+\.\d+)(?:\s+dev\s+(\S+))?', line)
            if m:
                mapping.setdefault('primary', m.group(1))
                if m.group(2):
                    mapping['default_ip_for_' + m.group(2)] = m.group(1)
    return mapping


def get_system_arp_entries() -> list[dict[str, str]]:
    """Returns structured ARP entries including IP, MAC, interface, and entry type."""
    entries: list[dict[str, str]] = []
    out = _run_cmd(['arp', '-a'])
    current_iface = ''
    for line in out.splitlines():
        hdr = re.match(r'Interface:\s+(\d+\.\d+\.\d+\.\d+)', line.strip())
        if hdr:
            current_iface = hdr.group(1)
            continue
        m = re.search(
            r'(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+(\w+)?',
            line,
        )
        if m:
            ip_addr, mac_raw = m.group(1), m.group(2)
            entry_type = (m.group(3) or 'dynamic').lower()
            if ip_addr.startswith('224.') or ip_addr.startswith('239.') or ip_addr.endswith('.255'):
                continue
            mac_norm = normalize_mac(mac_raw)
            if mac_norm in ('ff:ff:ff:ff:ff:ff', '00:00:00:00:00:00', 'N/A'):
                continue
            entries.append({
                'ip': ip_addr,
                'mac': mac_norm,
                'interface': current_iface,
                'type': entry_type,
                'vendor': lookup_mac_vendor(mac_norm),
            })
    return entries


def get_system_arp_table() -> dict[str, str]:
    """Compatibility helper mapping IP -> normalized MAC."""
    return {e['ip']: e['mac'] for e in get_system_arp_entries()}


def get_dns_servers() -> list[str]:
    """Reads configured DNS resolvers from ipconfig /all or /etc/resolv.conf."""
    servers: list[str] = []
    system = platform.system()
    if system == 'Windows':
        out = _run_cmd(['ipconfig', '/all'])
        capture = False
        for line in out.splitlines():
            if 'DNS Servers' in line:
                capture = True
                m = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                if m and m.group(1) not in servers:
                    servers.append(m.group(1))
            elif capture:
                stripped = line.strip()
                m = re.match(r'^(\d+\.\d+\.\d+\.\d+)$', stripped)
                if m:
                    if m.group(1) not in servers:
                        servers.append(m.group(1))
                elif ':' in stripped:
                    capture = False
    else:
        try:
            with open('/etc/resolv.conf', 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    if line.strip().startswith('nameserver'):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1] not in servers:
                            servers.append(parts[1])
        except OSError:
            pass
    return servers


def ping_host(host: str, count: int = 4, timeout_ms: int = 1000) -> dict[str, Any]:
    """Runs bounded ICMP ping and returns avg/min/max RTT, jitter, and packet loss %."""
    system = platform.system()
    if system == 'Windows':
        cmd = ['ping', '-n', str(count), '-w', str(timeout_ms), host]
    else:
        cmd = ['ping', '-c', str(count), '-W', str(max(1, timeout_ms // 1000)), host]

    out = _run_cmd(cmd, timeout=max(6, count * 2 + 2))
    rtts: list[float] = []
    for m in re.finditer(r'time[=<]\s*([\d.]+)\s*ms', out, re.IGNORECASE):
        try:
            rtts.append(float(m.group(1)))
        except ValueError:
            pass

    loss_match = re.search(r'(\d+(?:\.\d+)?)%\s*(?:packet\s+)?loss', out, re.IGNORECASE)
    loss_pct = float(loss_match.group(1)) if loss_match else (0.0 if rtts else 100.0)

    if rtts:
        avg_rtt = round(sum(rtts) / len(rtts), 2)
        min_rtt = round(min(rtts), 2)
        max_rtt = round(max(rtts), 2)
        if len(rtts) > 1:
            diffs = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
            jitter = round(sum(diffs) / len(diffs), 2)
        else:
            jitter = 0.0
    else:
        avg_rtt = min_rtt = max_rtt = jitter = None

    return {
        'target': host,
        'reachable': bool(rtts),
        'sent': count,
        'received': len(rtts),
        'loss_pct': round(loss_pct, 1),
        'avg_ms': avg_rtt,
        'min_ms': min_rtt,
        'max_ms': max_rtt,
        'jitter_ms': jitter,
        'samples_ms': rtts,
    }


def _probe_dns_udp_ms(resolver_ip: str, domain: str = 'example.com', timeout: float = 1.5) -> float | None:
    """Measures raw UDP DNS query RTT for an A record against a specific resolver."""
    # Minimal standards-compliant DNS query packet
    tx_id = b'\xab\xcd'
    flags = b'\x01\x00'
    counts = b'\x00\x01\x00\x00\x00\x00\x00\x00'
    qname = b''.join(bytes([len(label)]) + label.encode('ascii') for label in domain.split('.')) + b'\x00'
    qtype_class = b'\x00\x01\x00\x01'
    packet = tx_id + flags + counts + qname + qtype_class

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        sock.sendto(packet, (resolver_ip, 53))
        data, _ = sock.recvfrom(512)
        elapsed = (time.perf_counter() - t0) * 1000.0
        if len(data) >= 12 and data[:2] == tx_id:
            return round(elapsed, 2)
        return None
    except OSError:
        return None
    finally:
        sock.close()


def _probe_https_tls_ms(host: str = 'www.cloudflare.com', port: int = 443, timeout: float = 2.5) -> dict[str, Any]:
    """Measures TCP connect + TLS handshake time (Mist AI First-Connect style)."""
    t0 = time.perf_counter()
    tcp_ms = None
    tls_ms = None
    tls_version = None
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
        tcp_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        ctx = ssl.create_default_context()
        t1 = time.perf_counter()
        with ctx.wrap_socket(raw, server_hostname=host) as ssock:
            tls_ms = round((time.perf_counter() - t1) * 1000.0, 2)
            tls_version = ssock.version()
        return {
            'target': host,
            'reachable': True,
            'tcp_ms': tcp_ms,
            'tls_ms': tls_ms,
            'total_ms': round((tcp_ms or 0) + (tls_ms or 0), 2),
            'tls_version': tls_version,
        }
    except Exception as exc:
        return {
            'target': host,
            'reachable': False,
            'tcp_ms': tcp_ms,
            'tls_ms': None,
            'total_ms': None,
            'tls_version': None,
            'error': str(exc)[:100],
        }


def run_latency_pipeline(gateway_ip: str | None = None, dns_servers: list[str] | None = None) -> dict[str, Any]:
    """Runs end-to-end UX latency breakdown: Gateway -> DNS -> Resolver Benchmark -> TLS/WAN."""
    if not gateway_ip:
        gateway_ip = get_default_gateways().get('primary')
    if dns_servers is None:
        dns_servers = get_dns_servers()

    gw_probe = ping_host(gateway_ip, count=3, timeout_ms=800) if gateway_ip else {
        'target': 'N/A', 'reachable': False, 'loss_pct': 100.0, 'avg_ms': None, 'jitter_ms': None
    }
    wan_probe = ping_host('1.1.1.1', count=3, timeout_ms=1000)

    # DNS benchmarks
    current_dns = dns_servers[0] if dns_servers else (gateway_ip or '1.1.1.1')
    dns_benchmarks = []
    candidates = [
        ('Current DNS', current_dns),
        ('Cloudflare', '1.1.1.1'),
        ('Quad9 Security', '9.9.9.9'),
        ('Google DNS', '8.8.8.8'),
    ]
    seen = set()
    for label, ip_addr in candidates:
        if ip_addr in seen and label != 'Current DNS':
            continue
        seen.add(ip_addr)
        rtt = _probe_dns_udp_ms(ip_addr)
        dns_benchmarks.append({
            'label': label,
            'ip': ip_addr,
            'rtt_ms': rtt,
            'supports_doh': ip_addr in ('1.1.1.1', '9.9.9.9', '8.8.8.8', '1.0.0.1', '9.9.9.10'),
        })

    tls_probe = _probe_https_tls_ms('www.cloudflare.com')

    # Compute UX Score (0-100)
    score = 100
    if not gw_probe.get('reachable'):
        score -= 35
    else:
        gw_avg = gw_probe.get('avg_ms') or 0
        gw_loss = gw_probe.get('loss_pct') or 0
        gw_jit = gw_probe.get('jitter_ms') or 0
        if gw_avg > 30:
            score -= 20
        elif gw_avg > 12:
            score -= 10
        elif gw_avg > 6:
            score -= 4
        score -= min(25, int(gw_loss * 0.8))
        if gw_jit > 10:
            score -= 8

    curr_dns_ms = dns_benchmarks[0]['rtt_ms'] if dns_benchmarks else None
    if curr_dns_ms is None:
        score -= 15
    elif curr_dns_ms > 120:
        score -= 18
    elif curr_dns_ms > 60:
        score -= 10
    elif curr_dns_ms > 30:
        score -= 4

    if not wan_probe.get('reachable'):
        score -= 20
    else:
        wan_avg = wan_probe.get('avg_ms') or 0
        if wan_avg > 120:
            score -= 12
        elif wan_avg > 60:
            score -= 5
        score -= min(20, int((wan_probe.get('loss_pct') or 0) * 0.6))

    if not tls_probe.get('reachable'):
        score -= 10
    elif (tls_probe.get('total_ms') or 0) > 400:
        score -= 8

    fastest_dns = min(
        [d for d in dns_benchmarks if d['rtt_ms'] is not None],
        key=lambda d: d['rtt_ms'],
        default=None,
    )

    return {
        'gateway': gw_probe,
        'wan': wan_probe,
        'dns_servers': dns_servers,
        'dns_benchmarks': dns_benchmarks,
        'fastest_dns': fastest_dns,
        'tls_wan': tls_probe,
        'ux_score': max(0, min(100, score)),
    }


def detect_local_arp_conflicts(arp_entries: list[dict[str, str]] | None = None) -> list[dict[str, Any]]:
    """Detects duplicate MAC addresses claimed by multiple IPs (ARP spoofing indicator)."""
    if arp_entries is None:
        arp_entries = get_system_arp_entries()

    mac_to_ips: dict[str, set[str]] = {}
    ip_to_macs: dict[str, set[str]] = {}
    for e in arp_entries:
        mac_to_ips.setdefault(e['mac'], set()).add(e['ip'])
        ip_to_macs.setdefault(e['ip'], set()).add(e['mac'])

    conflicts: list[dict[str, Any]] = []
    for mac, ips in mac_to_ips.items():
        if len(ips) > 1:
            conflicts.append({
                'kind': 'DUPLICATE_MAC_MULTI_IP',
                'mac': mac,
                'ips': sorted(ips),
                'vendor': lookup_mac_vendor(mac),
                'severity': 'High',
                'note': (
                    'Multiple IP addresses resolve to the same MAC address. '
                    'This can indicate ARP spoofing / MitM interception, or a proxy-ARP router/VM bridge.'
                ),
            })
    for ip_addr, macs in ip_to_macs.items():
        if len(macs) > 1:
            conflicts.append({
                'kind': 'IP_MAC_CONFLICT',
                'ip': ip_addr,
                'macs': sorted(macs),
                'severity': 'Critical',
                'note': 'Single IP maps to conflicting MAC addresses in ARP cache (active spoofing or IP collision).',
            })
    return conflicts


def get_primary_local_subnet() -> str:
    """Returns the most likely active LAN CIDR subnet for quick audit defaults."""
    ifaces = get_network_interfaces()
    for iface in ifaces:
        if iface['recommended']:
            return iface['cidr']
    return '127.0.0.1'
