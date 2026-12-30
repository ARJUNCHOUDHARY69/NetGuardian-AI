"""
Upgraded Multi-Engine Defensive Network Scanner Service:
- Nmap integration (when binary available) with safe arguments
- High-speed threaded active discovery fallback (ARP cache harvest + TCP probe + ICMP check)
- Protocol-specific banner grabbing (no longer corrupts SSH/Redis/DB with HTTP GET!)
- Non-intrusive TLS/SSL cipher/cert inspection & HTTP security header auditing
- Expanded 400+ OUI database + randomized MAC detection + OS heuristic fingerprinting
- Live progress callback & cooperative cancellation support for SSE streaming
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import logging
import re
import socket
import time
from typing import Any, Callable

try:
    import nmap  # type: ignore
except ImportError:
    nmap = None

from app.services.net_diagnostics import get_default_gateways, get_system_arp_table
from app.services.oui_database import lookup_mac_category, lookup_mac_vendor
from app.services.tls_http_auditor import audit_http_headers, audit_tls_endpoint
from app.utils.validators import is_locally_administered_mac, normalize_mac

logger = logging.getLogger('ScannerService')

# Port profiles mapped by scan_depth so UI depth selection works even without Nmap!
PORTS_DISCOVERY: dict[int, str] = {
    22: 'ssh', 53: 'domain', 80: 'http', 135: 'msrpc', 443: 'https', 445: 'microsoft-ds', 3389: 'ms-wbt-server', 8080: 'http-proxy',
}

PORTS_FAST: dict[int, str] = {
    21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'domain', 80: 'http',
    110: 'pop3', 135: 'msrpc', 139: 'netbios-ssn', 143: 'imap', 443: 'https',
    445: 'microsoft-ds', 554: 'rtsp', 1883: 'mqtt', 3306: 'mysql', 3389: 'ms-wbt-server',
    5432: 'postgresql', 8080: 'http-proxy', 8443: 'https-alt',
}

PORTS_COMPREHENSIVE: dict[int, str] = {
    **PORTS_FAST,
    111: 'rpcbind', 515: 'printer', 631: 'ipp', 993: 'imaps', 995: 'pop3s',
    1433: 'ms-sql-s', 1521: 'oracle', 2049: 'nfs', 2375: 'docker-api', 2376: 'docker-tls',
    3000: 'http-dev', 5000: 'http-app', 5353: 'mdns', 5900: 'vnc', 5985: 'winrm',
    6379: 'redis', 8000: 'http-alt', 8081: 'http-proxy', 8888: 'http-alt',
    9000: 'http-admin', 9090: 'prometheus', 9100: 'jetdirect', 9200: 'elasticsearch', 27017: 'mongodb',
}

TLS_PORTS = {443, 8443, 993, 995, 2376}
HTTP_PORTS = {80, 8000, 8080, 8081, 8888, 3000, 5000, 9000, 9090}
HTTPS_PORTS = {443, 8443}


def classify_device(ip: str, hostname: str, ports: list[dict[str, Any]], mac: str = '', gateway_ip: str = '') -> str:
    port_nums = {p['port'] for p in ports}
    host_lower = (hostname or '').lower()
    mac_cat = lookup_mac_category(mac)

    if (gateway_ip and ip == gateway_ip) or ip.endswith('.1') or ip.endswith('.254') or any(k in host_lower for k in ('router', 'gateway', 'openwrt', 'mikrotik')):
        return 'Network Router / Gateway'
    if mac_cat in ('IP Camera',) or 554 in port_nums:
        return 'IP Camera / Surveillance Node'
    if mac_cat == 'Printer' or 9100 in port_nums or 631 in port_nums or 515 in port_nums:
        return 'Network Printer / MFP'
    if mac_cat == 'Access Point':
        return 'Wireless Access Point'
    if mac_cat == 'NAS Storage':
        return 'NAS Storage Appliance'
    if 3389 in port_nums or 445 in port_nums or 139 in port_nums or 135 in port_nums or 5985 in port_nums:
        return 'Windows Workstation / Server'
    if 2375 in port_nums or 2376 in port_nums:
        return 'Container Host (Docker Engine)'
    if 3306 in port_nums or 5432 in port_nums or 1433 in port_nums or 27017 in port_nums or 6379 in port_nums or 9200 in port_nums:
        return 'Database / Data Store Server'
    if 1883 in port_nums or mac_cat == 'IoT MCU':
        return 'IoT Smart Device / Sensor'
    if 22 in port_nums and (80 in port_nums or 443 in port_nums or 8080 in port_nums):
        return 'Linux / Unix Web Server'
    if 23 in port_nums or 21 in port_nums:
        return 'Legacy Embedded Infrastructure'
    if 22 in port_nums:
        return 'Linux / SSH Management Node'
    if 80 in port_nums or 443 in port_nums or 8080 in port_nums:
        return 'Web Application Host'
    if mac_cat not in ('Unknown', 'Generic Host'):
        return mac_cat
    return 'General Network Host'


def guess_os(ports: list[dict[str, Any]], device_type: str) -> str:
    port_nums = {p['port'] for p in ports}
    banners = ' '.join((p.get('banner') or '') + ' ' + (p.get('version') or '') for p in ports).lower()
    if 'ubuntu' in banners:
        return 'Linux (Ubuntu)'
    if 'debian' in banners:
        return 'Linux (Debian)'
    if 'centos' in banners or 'rhel' in banners:
        return 'Linux (RHEL/CentOS)'
    if 'windows' in banners or 'microsoft-iis' in banners or 3389 in port_nums or 5985 in port_nums or 135 in port_nums:
        return 'Microsoft Windows'
    if 'routeros' in banners or 'mikrotik' in banners:
        return 'MikroTik RouterOS'
    if 'openwrt' in banners:
        return 'OpenWrt Embedded Linux'
    if 'openssh' in banners or 22 in port_nums:
        return 'Linux / Unix-like'
    if 445 in port_nums or 139 in port_nums:
        return 'Windows / Samba'
    if 'camera' in device_type.lower() or 'printer' in device_type.lower():
        return 'Embedded Firmware / RTOS'
    return 'Unknown OS'


def _grab_protocol_banner(sock: socket.socket, port: int, default_svc: str) -> str:
    """Protocol-aware banner grabbing that avoids sending HTTP probes to non-HTTP services."""
    try:
        sock.settimeout(0.8)
        if port in (21, 22, 25, 110, 143, 5900):
            # Server speaks first!
            data = sock.recv(256).decode('utf-8', errors='ignore').strip()
            return data.splitlines()[0][:120] if data else default_svc
        if port == 6379:
            sock.sendall(b'PING\r\n')
            data = sock.recv(128).decode('utf-8', errors='ignore').strip()
            return f'Redis ({data[:40]})' if data else 'redis'
        if port in HTTP_PORTS:
            sock.sendall(b'HEAD / HTTP/1.0\r\nHost: local\r\n\r\n')
            data = sock.recv(512).decode('utf-8', errors='ignore')
            srv_match = re.search(r'^Server:\s*(.+)$', data, re.IGNORECASE | re.MULTILINE)
            if srv_match:
                return srv_match.group(1).strip()[:100]
            first = data.splitlines()[0].strip() if data else ''
            return first[:100] or default_svc
        if port == 23:
            data = sock.recv(128)
            if data:
                return 'Telnet listener active'
    except Exception:
        pass
    return default_svc


class ScannerService:
    def __init__(self) -> None:
        self.has_nmap = False
        self.nm = None
        if nmap is not None:
            try:
                self.nm = nmap.PortScanner()
                self.has_nmap = True
                logger.info('Nmap binary detected successfully.')
            except Exception as exc:
                logger.info(f'Nmap unavailable; using upgraded async TCP/ARP/TLS engine ({exc}).')

    @property
    def engine_label(self) -> str:
        return 'Nmap + TLS/HTTP Auditor' if self.has_nmap else 'Multi-Thread Socket + ARP + TLS Auditor'

    def execute_scan(
        self,
        target_subnet: str,
        scan_depth: str = 'comprehensive',
        progress_cb: Callable[[int, str, dict[str, Any] | None], None] | None = None,
        cancel_check: Callable[[], bool] | None = None,
        max_hosts: int = 256,
    ) -> list[dict[str, Any]]:
        """Runs a defensive audit with progress callbacks and optional cancellation."""
        if progress_cb:
            progress_cb(5, 'Harvesting local ARP cache and gateway table...', None)

        arp_cache = get_system_arp_table()
        gateway_ip = get_default_gateways().get('primary', '')

        if self.has_nmap and scan_depth in ('comprehensive', 'vulnerability', 'fast'):
            results = self._scan_nmap(target_subnet, scan_depth, progress_cb, cancel_check)
        else:
            results = self._scan_threaded_engine(
                target_subnet, scan_depth, arp_cache, progress_cb, cancel_check, max_hosts
            )

        # Enrich every discovered host
        total = max(1, len(results))
        for idx, host in enumerate(results):
            if cancel_check and cancel_check():
                break
            ip = host['ip']
            raw_mac = host.get('mac') or arp_cache.get(ip, 'N/A')
            norm_mac = normalize_mac(raw_mac)
            host['mac'] = norm_mac
            host['is_randomized_mac'] = is_locally_administered_mac(norm_mac)
            host['is_gateway'] = bool(gateway_ip and ip == gateway_ip) or ip.endswith('.1')

            if not host.get('vendor') or host['vendor'] in ('', 'Unknown', 'Unknown Vendor'):
                host['vendor'] = lookup_mac_vendor(norm_mac)

            host['device_type'] = classify_device(ip, host.get('hostname', ''), host.get('ports', []), norm_mac, gateway_ip)
            if not host.get('os_guess'):
                host['os_guess'] = guess_os(host.get('ports', []), host['device_type'])

            # Perform non-intrusive TLS/HTTP deep checks in comprehensive/vulnerability modes
            if scan_depth in ('comprehensive', 'vulnerability'):
                for p in host.get('ports', []):
                    pnum = p['port']
                    if pnum in TLS_PORTS:
                        tls_res = audit_tls_endpoint(ip, pnum, timeout=1.6)
                        p['tls_info'] = tls_res
                        p['is_encrypted'] = bool(tls_res.get('supported'))
                    if pnum in HTTP_PORTS:
                        p['http_info'] = audit_http_headers(ip, pnum, use_tls=False, timeout=1.5)
                    elif pnum in HTTPS_PORTS:
                        p['http_info'] = audit_http_headers(ip, pnum, use_tls=True, timeout=1.5)
                        p['is_encrypted'] = True
                    elif pnum == 22:
                        p['is_encrypted'] = True

            if progress_cb:
                pct = 75 + int(((idx + 1) / total) * 20)
                progress_cb(pct, f'Enriching host {ip} ({host["device_type"]})...', {'host_ip': ip})

        return results

    def _scan_nmap(
        self,
        target_subnet: str,
        scan_depth: str,
        progress_cb: Callable | None,
        cancel_check: Callable | None,
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        try:
            if scan_depth == 'fast':
                nmap_args = '-F -sV -T4 --host-timeout 20s'
            elif scan_depth == 'vulnerability':
                nmap_args = '-sV -O --script=vuln --top-ports 200 -T4 --host-timeout 60s'
            else:
                nmap_args = '-sV -O --top-ports 1000 -T4 --version-intensity 5 --host-timeout 45s'

            if progress_cb:
                progress_cb(20, f'Running Nmap ({nmap_args}) on {target_subnet}...', None)
            self.nm.scan(hosts=target_subnet, arguments=nmap_args)

            for host in self.nm.all_hosts():
                if cancel_check and cancel_check():
                    break
                info = self.nm[host]
                hostname = info.get('hostnames', [{}])[0].get('name', '') if info.get('hostnames') else ''
                os_match = info['osmatch'][0].get('name', '') if info.get('osmatch') else ''
                mac = info.get('addresses', {}).get('mac', 'N/A')
                vendor = info.get('vendor', {}).get(mac, '') if mac != 'N/A' else ''

                ports_list = []
                for proto in info.all_protocols():
                    for pnum in sorted(info[proto].keys()):
                        pd = info[proto][pnum]
                        if pd.get('state') == 'open':
                            ver = f"{pd.get('product', '')} {pd.get('version', '')}".strip() or pd.get('name', 'unknown')
                            ports_list.append({
                                'port': int(pnum),
                                'protocol': proto,
                                'service': pd.get('name', 'unknown'),
                                'version': ver,
                                'banner': ver,
                                'state': 'open',
                                'is_encrypted': int(pnum) in (22, 443, 8443, 993, 995),
                            })
                results.append({
                    'ip': host,
                    'hostname': hostname or 'Unknown',
                    'mac': mac,
                    'vendor': vendor,
                    'os_guess': os_match,
                    'status': info.get('status', {}).get('state', 'online'),
                    'discovery_method': 'Nmap',
                    'rtt_ms': None,
                    'ports': ports_list,
                })
        except Exception as exc:
            logger.warning(f'Nmap execution error, falling back to threaded engine: {exc}')
            return self._scan_threaded_engine(
                target_subnet, scan_depth, get_system_arp_table(), progress_cb, cancel_check, 256
            )
        return results

    def _scan_threaded_engine(
        self,
        target_subnet: str,
        scan_depth: str,
        arp_cache: dict[str, str],
        progress_cb: Callable | None,
        cancel_check: Callable | None,
        max_hosts: int,
    ) -> list[dict[str, Any]]:
        port_map = {
            'discovery': PORTS_DISCOVERY,
            'fast': PORTS_FAST,
            'comprehensive': PORTS_COMPREHENSIVE,
            'vulnerability': PORTS_COMPREHENSIVE,
        }.get(scan_depth, PORTS_COMPREHENSIVE)

        try:
            net = ipaddress.ip_network(target_subnet, strict=False)
            if net.num_addresses == 1:
                hosts_to_scan = [str(net.network_address)]
            else:
                hosts_to_scan = [str(ip) for ip in net.hosts()][:max_hosts]
        except ValueError:
            hosts_to_scan = [target_subnet]

        # Ensure hosts already present in ARP cache inside this subnet are always scanned first
        arp_hits_in_subnet = set()
        for ip_str in arp_cache:
            try:
                if ip_str in hosts_to_scan:
                    arp_hits_in_subnet.add(ip_str)
            except Exception:
                pass

        total_hosts = max(1, len(hosts_to_scan))
        timeout_sec = 0.25 if len(hosts_to_scan) > 16 else 0.45
        results: list[dict[str, Any]] = []

        if progress_cb:
            progress_cb(12, f'Sweeping {len(hosts_to_scan)} LAN addresses (ICMP + ARP warming) & {len(port_map)} ports...', None)

        # Warm the OS ARP cache with fast bounded ICMP pings on local subnets (<= 256 hosts)
        # so firewalled phones/TVs/laptops still respond at Layer 2 and appear in `arp -a`!
        icmp_alive: set[str] = set()
        if 1 < len(hosts_to_scan) <= 256 and not (cancel_check and cancel_check()):
            import platform as _plat
            import subprocess as _sp
            is_win = _plat.system() == 'Windows'
            def _ping_one(ip_str: str) -> str | None:
                if cancel_check and cancel_check():
                    return None
                cmd = ['ping', '-n', '1', '-w', '350', ip_str] if is_win else ['ping', '-c', '1', '-W', '1', ip_str]
                try:
                    rc = _sp.run(
                        cmd, stdout=_sp.DEVNULL, stderr=_sp.DEVNULL, timeout=1.5,
                        creationflags=0x08000000 if is_win else 0,
                    ).returncode
                    return ip_str if rc == 0 else None
                except Exception:
                    return None

            with concurrent.futures.ThreadPoolExecutor(max_workers=48) as pex:
                for res_ip in pex.map(_ping_one, hosts_to_scan):
                    if res_ip:
                        icmp_alive.add(res_ip)

            # Re-harvest ARP table AFTER warming to pick up every live Layer-2 neighbor!
            fresh_arp = get_system_arp_table()
            arp_cache.update(fresh_arp)
            arp_hits_in_subnet = {ip_str for ip_str in arp_cache if ip_str in hosts_to_scan}
            if progress_cb:
                progress_cb(30, f'ARP/ICMP found {len(arp_hits_in_subnet | icmp_alive)} live Layer-2 host(s); probing TCP services...', None)

        def probe_host(ip: str) -> dict[str, Any] | None:
            if cancel_check and cancel_check():
                return None
            open_ports: list[dict[str, Any]] = []
            rtt_ms: float | None = None
            in_arp = ip in arp_hits_in_subnet
            in_icmp = ip in icmp_alive

            for port_num, default_svc in port_map.items():
                if cancel_check and cancel_check():
                    break
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout_sec)
                t0 = time.perf_counter()
                try:
                    code = sock.connect_ex((ip, port_num))
                    if code == 0:
                        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
                        if rtt_ms is None or elapsed < rtt_ms:
                            rtt_ms = elapsed
                        banner = _grab_protocol_banner(sock, port_num, default_svc)
                        open_ports.append({
                            'port': port_num,
                            'protocol': 'tcp',
                            'service': default_svc,
                            'version': banner,
                            'banner': banner,
                            'state': 'open',
                            'is_encrypted': port_num in (22, 443, 8443, 993, 995, 2376),
                        })
                except OSError:
                    pass
                finally:
                    sock.close()

            if open_ports or in_arp or in_icmp:
                hostname = 'Unknown'
                try:
                    hostname = socket.gethostbyaddr(ip)[0]
                except OSError:
                    pass
                methods = []
                if in_icmp:
                    methods.append('ICMP')
                if in_arp:
                    methods.append('ARP')
                if open_ports:
                    methods.append('TCP')
                return {
                    'ip': ip,
                    'hostname': hostname,
                    'mac': arp_cache.get(ip, 'N/A'),
                    'vendor': 'Unknown',
                    'os_guess': '',
                    'status': 'online',
                    'discovery_method': ' + '.join(methods) or 'TCP',
                    'rtt_ms': rtt_ms,
                    'ports': sorted(open_ports, key=lambda p: p['port']),
                }
            return None

        completed = 0
        workers = min(40, max(4, len(hosts_to_scan)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            future_map = {ex.submit(probe_host, ip): ip for ip in hosts_to_scan}
            for fut in concurrent.futures.as_completed(future_map):
                completed += 1
                res = fut.result()
                if res:
                    results.append(res)
                if progress_cb and (completed == total_hosts or completed % max(1, total_hosts // 20) == 0 or res):
                    pct = 12 + int((completed / total_hosts) * 60)
                    msg = (
                        f"Discovered {res['ip']} ({len(res['ports'])} open ports)"
                        if res
                        else f'Scanned {completed}/{total_hosts} hosts...'
                    )
                    progress_cb(pct, msg, {'discovered_ip': res['ip'], 'ports': len(res['ports'])} if res else None)

        results.sort(key=lambda x: ipaddress.ip_address(x['ip']))
        return results
