from app.utils.validators import validate_target_subnet
from app.services.risk_engine import RiskEngine

def test_validate_target_subnet():
    # Valid CIDR
    valid, res = validate_target_subnet('192.168.1.0/24')
    assert valid is True
    assert res == '192.168.1.0/24'

    # Valid IP
    valid, res = validate_target_subnet('127.0.0.1')
    assert valid is True
    assert res == '127.0.0.1'

    # Invalid string
    valid, res = validate_target_subnet('invalid_ip_format')
    assert valid is False

def test_risk_engine_rules():
    mock_ports = [
        {'port': 23, 'service': 'telnet', 'version': 'telnetd', 'state': 'open'},
        {'port': 21, 'service': 'ftp', 'version': 'vsftpd 3.0.3', 'state': 'open'},
        {'port': 3389, 'service': 'ms-wbt-server', 'version': 'RDP', 'state': 'open'}
    ]

    findings = RiskEngine.evaluate_device_risks(mock_ports)
    assert len(findings) == 3
    severities = [f['severity'] for f in findings]
    assert 'Critical' in severities # Telnet
    assert 'High' in severities # FTP & RDP
