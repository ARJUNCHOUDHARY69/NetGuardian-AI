import socket
import logging
import nmap
import ipaddress
import subprocess
import re
import concurrent.futures
from typing import List, Dict, Any

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger('ScannerService')

# Standard top audited ports for socket fallback scan
AUDIT_PORTS = {
    21: 'ftp',
    22: 'ssh',
    23: 'telnet',
    25: 'smtp',
    53: 'domain',
    80: 'http',
    110: 'pop3',
    139: 'netbios-ssn',
    143: 'imap',
    443: 'https',
    445: 'microsoft-ds',
    1433: 'ms-sql-s',
    3306: 'mysql',
    3389: 'ms-wbt-server',
    5432: 'postgresql',
    8080: 'http-proxy',
    27017: 'mongodb',
    6379: 'redis'
}

MAC_OUI_MAP = {
    '00:00:0c': 'Cisco Systems',
    '00:1a:2b': 'Cisco Systems',
    '00:50:56': 'VMware Inc.',
    '00:0c:29': 'VMware Inc.',
    '00:15:5d': 'Microsoft Corporation (Hyper-V)',
    'b8:27:eb': 'Raspberry Pi Foundation',
    'dc:a6:32': 'Raspberry Pi Foundation',
    'e4:5f:01': 'Raspberry Pi Foundation',
    '00:1e:c9': 'Dell Inc.',
    '00:14:22': 'Dell Inc.',
    '00:25:b3': 'Hewlett Packard',
    '3c:d9:2b': 'Hewlett Packard',
    '00:1c:42': 'Parallels IP Holdings',
    '08:00:27': 'Oracle VirtualBox',
    'ac:de:48': 'Apple Inc.',
    'f0:18:98': 'Apple Inc.',
    'a4:83:e7': 'Apple Inc.',
    '70:85:c2': 'Apple Inc.',
    '00:18:01': 'TP-Link Technologies',
    'ec:08:6b': 'TP-Link Technologies',
    '50:c7:bf': 'TP-Link Technologies',
    '00:14:6c': 'Netgear Inc.',
    'e0:46:9a': 'Netgear Inc.',
    '00:11:32': 'Synology Inc.',
    '00:08:9b': 'QNAP Systems Inc.',
    '00:1d:7e': 'Linksys',
    '00:21:29': 'Cisco-Linksys',
    '00:e0:4c': 'Realtek Semiconductor'
}

def get_system_arp_table() -> Dict[str, str]:
    arp_map = {}
    try:
        output = subprocess.check_output(['arp', '-a'], text=True, errors='ignore')
        pattern = re.compile(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+([0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2})')
        for match in pattern.finditer(output):
            ip, mac = match.group(1), match.group(2).replace('-', ':').lower()
            arp_map[ip] = mac
    except Exception as e:
        logger.debug(f"ARP table parse exception: {e}")
    return arp_map

def lookup_mac_vendor(mac: str) -> str:
    if not mac or mac == 'N/A':
        return 'Unknown Vendor'
    clean_mac = mac.lower().replace('-', ':')
    prefix = clean_mac[:8]
    return MAC_OUI_MAP.get(prefix, 'Network Device (Vendor Unspecified)')

def classify_device(ip: str, hostname: str, ports: List[Dict[str, Any]]) -> str:
    port_nums = {p['port'] for p in ports}
    host_lower = hostname.lower()

    if ip.endswith('.1') or ip.endswith('.254') or 'router' in host_lower or 'gateway' in host_lower:
        return 'Network Router / Gateway'
    elif 3389 in port_nums or 445 in port_nums or 139 in port_nums:
        return 'Windows Workstation / Enterprise Server'
    elif 22 in port_nums and (80 in port_nums or 443 in port_nums):
        return 'Linux / Unix Web Infrastructure Server'
    elif 3306 in port_nums or 5432 in port_nums or 1433 in port_nums or 27017 in port_nums:
        return 'Database Node / Analytics Server'
    elif 23 in port_nums or 21 in port_nums:
        return 'Legacy Infrastructure / Embedded Device'
    elif 22 in port_nums:
        return 'Linux Host / SSH Management Node'
    elif 80 in port_nums or 443 in port_nums or 8080 in port_nums:
        return 'HTTP Application Host'
    else:
        return 'General Network Host'

class ScannerService:
    def __init__(self):
        self.has_nmap = False
        try:
            self.nm = nmap.PortScanner()
            self.has_nmap = True
            logger.info("Nmap binary detected successfully.")
        except Exception as e:
            logger.warning(f"Nmap binary not found in system PATH. Enabling high-speed Socket Fallback Scanner. Error: {e}")

    def execute_scan(self, target_subnet: str, scan_depth: str = 'comprehensive') -> List[Dict[str, Any]]:
        """
        Runs network scan based on selected scan_depth ('fast', 'comprehensive', 'vulnerability').
        """
        arp_cache = get_system_arp_table()

        if self.has_nmap:
            results = self._scan_nmap(target_subnet, scan_depth)
        else:
            results = self._scan_socket_fallback(target_subnet)

        # Enrich device telemetry
        for host in results:
            ip = host['ip']
            if (not host.get('mac') or host['mac'] == 'N/A' or 'Socket' in host.get('mac', '')) and ip in arp_cache:
                host['mac'] = arp_cache[ip]

            if not host.get('vendor') or host['vendor'] in ('', 'Unknown'):
                host['vendor'] = lookup_mac_vendor(host.get('mac', ''))

            host['device_type'] = classify_device(ip, host.get('hostname', ''), host.get('ports', []))
            
            if host['vendor'] and host['vendor'] != 'Unknown Vendor':
                host['vendor_info'] = f"{host['vendor']} ({host['device_type']})"
            else:
                host['vendor_info'] = host['device_type']

        return results

    def _scan_nmap(self, target_subnet: str, scan_depth: str = 'comprehensive') -> List[Dict[str, Any]]:
        results = []
        try:
            # Determine nmap arguments based on UI scan depth selection
            if scan_depth == 'fast':
                nmap_args = '-F -sV -T4 --host-timeout 20s'
            elif scan_depth == 'vulnerability':
                nmap_args = '-sV -O --script=vuln --top-ports 200 -T4 --host-timeout 60s'
            else: # 'comprehensive'
                nmap_args = '-sV -O --top-ports 1000 -T4 --version-intensity 5 --host-timeout 45s'

            logger.info(f"Initiating Nmap scan ({scan_depth}) against {target_subnet} using args: {nmap_args}")
            self.nm.scan(hosts=target_subnet, arguments=nmap_args)

            for host in self.nm.all_hosts():
                host_info = self.nm[host]
                status = host_info.get('status', {}).get('state', 'online')
                hostname = host_info.get('hostnames', [{}])[0].get('name', '') if host_info.get('hostnames') else ''
                
                os_match = ''
                if 'osmatch' in host_info and host_info['osmatch']:
                    os_match = host_info['osmatch'][0].get('name', '')

                mac = ''
                vendor = os_match
                if 'addresses' in host_info and 'mac' in host_info['addresses']:
                    mac = host_info['addresses']['mac']
                    if 'vendor' in host_info and mac in host_info['vendor']:
                        vendor = f"{host_info['vendor'][mac]} ({os_match})" if os_match else host_info['vendor'][mac]

                ports_list = []
                for proto in host_info.all_protocols():
                    lport = host_info[proto].keys()
                    for port_num in lport:
                        port_data = host_info[proto][port_num]
                        state = port_data.get('state', 'open')
                        if state == 'open':
                            service_name = port_data.get('name', 'unknown')
                            product = port_data.get('product', '')
                            version = port_data.get('version', '')
                            full_version = f"{product} {version}".strip() or service_name

                            ports_list.append({
                                'port': int(port_num),
                                'protocol': proto,
                                'service': service_name,
                                'version': full_version,
                                'state': state
                            })

                results.append({
                    'ip': host,
                    'hostname': hostname or socket.getfqdn(host) or 'Unknown',
                    'mac': mac or 'N/A',
                    'vendor': vendor or 'Unknown',
                    'status': status,
                    'ports': ports_list
                })
        except Exception as e:
            logger.error(f"Nmap scan error: {e}. Falling back to socket probe.")
            return self._scan_socket_fallback(target_subnet)

        return results

    def _scan_socket_fallback(self, target_subnet: str) -> List[Dict[str, Any]]:
        logger.info(f"Running socket fallback scan for {target_subnet}...")
        results = []

        try:
            net = ipaddress.ip_network(target_subnet, strict=False)
            hosts_to_scan = [str(ip) for ip in net.hosts()]
            if len(hosts_to_scan) > 256:
                hosts_to_scan = hosts_to_scan[:256]
        except Exception:
            hosts_to_scan = [target_subnet]

        def probe_host(ip: str) -> Dict[str, Any] | None:
            open_ports = []
            is_alive = False

            for port, default_svc in AUDIT_PORTS.items():
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.4)
                    result = sock.connect_ex((ip, port))
                    if result == 0:
                        is_alive = True
                        banner = default_svc
                        try:
                            sock.send(b'HEAD / HTTP/1.0\r\n\r\n')
                            received = sock.recv(64).decode('utf-8', errors='ignore').strip()
                            if received:
                                banner = f"{default_svc} ({received[:35]})"
                        except Exception:
                            pass

                        open_ports.append({
                            'port': port,
                            'protocol': 'tcp',
                            'service': default_svc,
                            'version': banner,
                            'state': 'open'
                        })
                    sock.close()
                except Exception:
                    pass

            if is_alive or len(open_ports) > 0:
                hostname = 'Unknown'
                try:
                    hostname = socket.gethostbyaddr(ip)[0]
                except Exception:
                    pass

                return {
                    'ip': ip,
                    'hostname': hostname,
                    'mac': 'N/A',
                    'vendor': 'Unknown',
                    'status': 'online',
                    'ports': open_ports
                }
            return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=30) as executor:
            future_to_ip = {executor.submit(probe_host, ip): ip for ip in hosts_to_scan}
            for future in concurrent.futures.as_completed(future_to_ip):
                res = future.result()
                if res:
                    results.append(res)

        return sorted(results, key=lambda x: ipaddress.ip_address(x['ip']))
