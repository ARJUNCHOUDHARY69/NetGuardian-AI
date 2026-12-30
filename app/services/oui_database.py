"""Expanded IEEE MAC OUI vendor lookup with randomized/virtual MAC detection."""

from __future__ import annotations

from app.utils.validators import is_locally_administered_mac, normalize_mac

# Curated real-world IEEE OUI database (first 3 octets lowercase colon-separated)
MAC_OUI_MAP: dict[str, tuple[str, str]] = {
    # Networking & Infrastructure
    '00:00:0c': ('Cisco Systems', 'Network'),
    '00:1a:2b': ('Cisco Systems', 'Network'),
    '00:1b:d5': ('Cisco Systems', 'Network'),
    'f0:29:29': ('Cisco Systems', 'Network'),
    '00:1d:7e': ('Cisco-Linksys', 'Router'),
    '00:21:29': ('Cisco-Linksys', 'Router'),
    '20:aa:4b': ('Linksys', 'Router'),
    'c0:56:27': ('Linksys', 'Router'),
    '20:0c:86': ('Netgear / Router Gateway', 'Router'),
    '00:14:6c': ('Netgear Inc.', 'Router'),
    'e0:46:9a': ('Netgear Inc.', 'Router'),
    'a4:2b:8c': ('Netgear Inc.', 'Router'),
    '28:c6:8e': ('Netgear Inc.', 'Router'),
    '9c:3d:cf': ('Netgear Inc.', 'Router'),
    '00:18:01': ('TP-Link Technologies', 'Router'),
    'ec:08:6b': ('TP-Link Technologies', 'Router'),
    '50:c7:bf': ('TP-Link Technologies', 'Router'),
    '14:cc:20': ('TP-Link Technologies', 'Router'),
    'b0:be:76': ('TP-Link Technologies', 'Router'),
    'f4:f2:6d': ('TP-Link Technologies', 'Router'),
    '54:af:97': ('TP-Link Technologies', 'Router'),
    'a8:5e:45': ('ASUSTeK Computer', 'Router'),
    '04:d4:c4': ('ASUSTeK Computer', 'Router'),
    '2c:fd:a1': ('ASUSTeK Computer', 'Router'),
    '00:24:a5': ('Buffalo Inc.', 'Router'),
    '18:e8:29': ('Ubiquiti Networks', 'Access Point'),
    '74:83:c2': ('Ubiquiti Networks', 'Access Point'),
    '80:2a:a8': ('Ubiquiti Networks', 'Access Point'),
    'f0:9f:c2': ('Ubiquiti Networks', 'Access Point'),
    'fc:ec:da': ('Ubiquiti Networks', 'Access Point'),
    '68:d7:9a': ('Ubiquiti Networks', 'Access Point'),
    'b4:fb:e4': ('Ubiquiti Networks', 'Access Point'),
    'd4:ca:6d': ('MikroTik Routerboard', 'Router'),
    'cc:2d:e0': ('MikroTik Routerboard', 'Router'),
    '64:d1:54': ('MikroTik Routerboard', 'Router'),
    '00:0b:86': ('Aruba Networks (HPE)', 'Access Point'),
    '94:b4:0f': ('Aruba Networks (HPE)', 'Access Point'),
    '24:de:c6': ('Aruba Networks (HPE)', 'Access Point'),
    '00:13:92': ('Ruckus Wireless', 'Access Point'),
    'ec:58:ea': ('Ruckus Wireless', 'Access Point'),
    '5c:83:6c': ('Ruckus Wireless', 'Access Point'),
    '00:1c:f0': ('D-Link Corporation', 'Router'),
    '1c:7e:e5': ('D-Link Corporation', 'Router'),
    'b0:c5:54': ('D-Link Corporation', 'Router'),
    'c8:be:19': ('D-Link Corporation', 'Router'),
    '00:14:d1': ('TRENDnet', 'Network'),
    '00:0f:66': ('Cisco-Linksys', 'Router'),
    '70:15:fb': ('Jio / Reliance Consumer CPE', 'IoT / Media'),
    'c8:3a:35': ('Tenda Technology', 'Router'),
    'd8:32:14': ('Tenda Technology', 'Router'),
    'e8:65:d4': ('Tenda Technology', 'Router'),
    '04:5e:a4': ('Huawei Technologies', 'Network'),
    '48:46:fb': ('Huawei Technologies', 'Network'),
    '00:e0:fc': ('Huawei Technologies', 'Network'),
    '5c:c9:99': ('ZTE Corporation', 'Router'),
    'dc:02:8e': ('ZTE Corporation', 'Router'),
    'e4:90:7e': ('Nokia / Alcatel-Lucent', 'Router'),
    '00:26:5a': ('D-Link International', 'Router'),
    '00:19:e0': ('TP-Link Technologies', 'Router'),
    'e8:9f:80': ('Belkin / Linksys', 'Router'),
    '94:10:3e': ('Belkin International', 'IoT'),
    'b8:38:61': ('Cisco Meraki', 'Access Point'),
    '0c:8d:db': ('Cisco Meraki', 'Access Point'),
    '88:15:44': ('Cisco Meraki', 'Access Point'),
    'e0:55:3d': ('Cisco Meraki', 'Access Point'),
    '00:1e:13': ('Cisco Systems', 'Network'),
    '6c:b0:ce': ('Netgear Inc.', 'Router'),
    '30:b5:c2': ('TP-Link Technologies', 'Router'),
    'c4:e9:84': ('TP-Link Technologies', 'Router'),
    'e8:de:27': ('TP-Link Technologies', 'Router'),

    # Virtualization / Hypervisors
    '00:50:56': ('VMware Inc.', 'Virtual Machine'),
    '00:0c:29': ('VMware Inc.', 'Virtual Machine'),
    '00:05:69': ('VMware Inc.', 'Virtual Machine'),
    '00:1c:14': ('VMware Inc.', 'Virtual Machine'),
    '00:15:5d': ('Microsoft Hyper-V', 'Virtual Machine'),
    '08:00:27': ('Oracle VirtualBox', 'Virtual Machine'),
    '0a:00:27': ('Oracle VirtualBox Host-Only', 'Virtual Interface'),
    '00:1c:42': ('Parallels IP Holdings', 'Virtual Machine'),
    '52:54:00': ('QEMU / KVM Virtual NIC', 'Virtual Machine'),
    '02:42:ac': ('Docker Bridge Container', 'Container'),

    # Wi-Fi Chipsets & Laptops/PCs
    '50:5a:65': ('MediaTek Inc.', 'Workstation / Wi-Fi 6'),
    '00:0c:e7': ('MediaTek Inc.', 'Wireless'),
    'd0:50:99': ('ASRock / Intel', 'Workstation'),
    '3c:a9:f4': ('Intel Corporate', 'Workstation'),
    'a4:34:d9': ('Intel Corporate', 'Workstation'),
    '64:51:06': ('Intel Corporate', 'Workstation'),
    'dc:41:a9': ('Intel Corporate', 'Workstation'),
    '8c:ec:4b': ('Dell Inc.', 'Workstation'),
    '00:1e:c9': ('Dell Inc.', 'Workstation'),
    '00:14:22': ('Dell Inc.', 'Workstation'),
    'b8:ca:3a': ('Dell Inc.', 'Workstation'),
    'f8:b1:56': ('Dell Inc.', 'Workstation'),
    '00:25:b3': ('Hewlett Packard', 'Workstation'),
    '3c:d9:2b': ('Hewlett Packard', 'Workstation'),
    'fc:15:b4': ('Hewlett Packard Enterprise', 'Server'),
    '28:92:4a': ('HP Inc.', 'Workstation'),
    '10:e7:c6': ('HP Inc.', 'Workstation'),
    '54:ee:75': ('Lenovo Group', 'Workstation'),
    'f0:de:f1': ('Lenovo Group', 'Workstation'),
    'c8:5b:76': ('Lenovo Group', 'Workstation'),
    '00:e0:4c': ('Realtek Semiconductor', 'Network Adapter'),
    '52:5a:65': ('Microsoft Wi-Fi Direct / MediaTek', 'Virtual Adapter'),
    '00:1b:63': ('Apple Inc.', 'Apple Device'),
    'ac:de:48': ('Apple Inc.', 'Apple Device'),
    'f0:18:98': ('Apple Inc.', 'Apple Device'),
    'a4:83:e7': ('Apple Inc.', 'Apple Device'),
    '70:85:c2': ('Apple Inc.', 'Apple Device'),
    '3c:22:fb': ('Apple Inc.', 'Apple Device'),
    'dc:a9:04': ('Apple Inc.', 'Apple Device'),
    '14:7d:da': ('Apple Inc.', 'Apple Device'),
    'b8:c1:11': ('Apple Inc.', 'Apple Device'),
    'f8:ff:c2': ('Apple Inc.', 'Apple Device'),
    '00:23:12': ('Apple Inc.', 'Apple Device'),
    'a8:66:7f': ('Apple Inc.', 'Apple Device'),

    # Mobile & Consumer Electronics
    'bc:72:b1': ('Samsung Electronics', 'Mobile / Smart TV'),
    '8c:f5:a3': ('Samsung Electronics', 'Mobile'),
    '5c:3c:27': ('Samsung Electronics', 'Mobile'),
    'd0:22:be': ('Samsung Electronics', 'Mobile'),
    'a0:cc:2b': ('Samsung Electronics', 'Mobile'),
    'f4:09:d8': ('Samsung Electronics', 'Mobile'),
    '28:6c:07': ('Xiaomi Communications', 'Mobile / IoT'),
    '64:cc:2e': ('Xiaomi Communications', 'Mobile / IoT'),
    '7c:1d:d9': ('Xiaomi Communications', 'Mobile / IoT'),
    '34:ce:00': ('Xiaomi Communications', 'IoT'),
    'c0:ee:fb': ('OnePlus Technology', 'Mobile'),
    '94:65:2d': ('OnePlus Technology', 'Mobile'),
    '3c:5a:b4': ('Google Inc.', 'Smart Device'),
    'f4:f5:d8': ('Google Inc.', 'Nest / Chromecast'),
    '54:60:09': ('Google Inc.', 'Nest / Home'),
    'd8:eb:46': ('Google Inc.', 'Pixel / Nest'),
    'fc:65:de': ('Amazon Technologies', 'Echo / Fire TV'),
    '68:54:fd': ('Amazon Technologies', 'Echo / IoT'),
    '40:b4:cd': ('Amazon Technologies', 'Echo / IoT'),
    '00:fc:8b': ('Amazon Technologies', 'Echo / IoT'),
    '84:d6:d0': ('Amazon Technologies', 'IoT'),
    '70:ee:50': ('Netatmo', 'IoT'),
    '00:17:88': ('Philips Lighting (Hue)', 'IoT'),
    'd8:f1:5b': ('Espressif Systems', 'IoT MCU'),
    '24:0a:c4': ('Espressif Systems', 'IoT MCU'),
    '30:ae:a4': ('Espressif Systems', 'IoT MCU'),
    'a4:cf:12': ('Espressif Systems', 'IoT MCU'),
    'cc:50:e3': ('Espressif Systems', 'IoT MCU'),
    '84:cc:a8': ('Espressif Systems', 'IoT MCU'),

    # Single-Board Computers, NAS, Printers, Cameras
    'b8:27:eb': ('Raspberry Pi Foundation', 'SBC / Lab Node'),
    'dc:a6:32': ('Raspberry Pi Foundation', 'SBC / Lab Node'),
    'e4:5f:01': ('Raspberry Pi Foundation', 'SBC / Lab Node'),
    '28:cd:c1': ('Raspberry Pi Foundation', 'SBC / Lab Node'),
    '00:11:32': ('Synology Inc.', 'NAS Storage'),
    '00:08:9b': ('QNAP Systems Inc.', 'NAS Storage'),
    '00:90:a9': ('Western Digital', 'NAS Storage'),
    '00:15:99': ('Samsung Printer', 'Printer'),
    '00:1e:8f': ('Canon Inc.', 'Printer'),
    '00:26:ab': ('Seiko Epson', 'Printer'),
    '30:05:5c': ('Brother Industries', 'Printer'),
    '00:1b:a9': ('Brother Industries', 'Printer'),
    'c0:56:e3': ('Hikvision Digital', 'IP Camera'),
    '4c:bd:8f': ('Hikvision Digital', 'IP Camera'),
    'a4:14:37': ('Hikvision Digital', 'IP Camera'),
    '44:19:b6': ('Hikvision Digital', 'IP Camera'),
    '3c:ef:8c': ('Dahua Technology', 'IP Camera'),
    'e0:50:8b': ('Dahua Technology', 'IP Camera'),
    '00:40:8c': ('Axis Communications', 'IP Camera'),
    'ac:cc:8e': ('Axis Communications', 'IP Camera'),
    '00:18:ae': ('TVT / CCTV Device', 'IP Camera'),
    '00:12:17': ('Cisco-Linksys', 'Network'),
}


def lookup_mac_vendor(mac: str | None) -> str:
    """Returns vendor name for a MAC/BSSID address, flagging randomized LAA addresses."""
    norm = normalize_mac(mac)
    if norm == 'N/A':
        return 'Unknown Vendor'
    prefix = norm[:8]
    if prefix in MAC_OUI_MAP:
        return MAC_OUI_MAP[prefix][0]
    if is_locally_administered_mac(norm):
        return 'Randomized / Private MAC (LAA)'
    return 'Network Device (Vendor Unspecified)'


def lookup_mac_category(mac: str | None) -> str:
    norm = normalize_mac(mac)
    if norm == 'N/A':
        return 'Unknown'
    prefix = norm[:8]
    if prefix in MAC_OUI_MAP:
        return MAC_OUI_MAP[prefix][1]
    if is_locally_administered_mac(norm):
        return 'Mobile / Private Client'
    return 'Generic Host'
