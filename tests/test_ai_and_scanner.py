from app.services.ai_assistant import AIAssistantService
from app.services.scanner_service import lookup_mac_vendor, classify_device, get_system_arp_table

def test_mac_vendor_resolution():
    # Cisco OUI
    cisco_vendor = lookup_mac_vendor('00:00:0c:11:22:33')
    assert 'Cisco' in cisco_vendor

    # Raspberry Pi OUI
    rpi_vendor = lookup_mac_vendor('b8:27:eb:aa:bb:cc')
    assert 'Raspberry Pi' in rpi_vendor

    # Unknown MAC
    unknown_vendor = lookup_mac_vendor('99:99:99:99:99:99')
    assert unknown_vendor == 'Network Device (Vendor Unspecified)'

def test_device_classification():
    # Router test
    dev_type = classify_device('192.168.1.1', 'router.local', [])
    assert dev_type == 'Network Router / Gateway'

    # Windows server test
    dev_type = classify_device('192.168.1.50', 'win-srv', [{'port': 3389}, {'port': 445}])
    assert 'Windows' in dev_type

def test_ai_assistant_service(app, client):
    # Test generic prompt
    reply = AIAssistantService.generate_response('How do I fix Telnet exposure?')
    assert 'Port 23' in reply or 'Telnet' in reply

    # Test login client call to /api/chat
    client.post('/auth/login', data={'username': 'testauditor', 'password': 'Secret123!'}, follow_redirects=True)
    res = client.post('/api/chat', json={'message': 'How to secure FTP?'})
    assert res.status_code == 200
    assert 'FTP' in res.json['reply']
