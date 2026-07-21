import os
from datetime import datetime
from app import db
from app.models.scan import Scan
from app.models.device import Device
from app.models.port import Port
from app.models.finding import Finding
from app.services.pdf_service import PDFReportGenerator

def test_pdf_report_generation(app, tmp_path):
    with app.app_context():
        scan = Scan(
            user_id=1,
            target_subnet='192.168.1.0/24',
            status='Completed',
            total_hosts=1,
            open_ports_count=1,
            overall_risk_score=25
        )
        db.session.add(scan)
        db.session.flush()

        dev = Device(
            scan_id=scan.id,
            ip_address='192.168.1.50',
            hostname='test-router.local',
            mac_address='00:11:22:33:44:55',
            vendor='TestCorp',
            status='online'
        )
        db.session.add(dev)
        db.session.flush()

        port = Port(
            device_id=dev.id,
            port_number=23,
            protocol='tcp',
            service_name='telnet',
            service_version='Telnet Daemon 1.0',
            state='open'
        )
        db.session.add(port)

        finding = Finding(
            device_id=dev.id,
            severity='Critical',
            title='Unencrypted Telnet Management Exposed (Port 23)',
            description='Telnet transmits data in plain text.',
            remediation='Disable Telnet and use SSH.'
        )
        db.session.add(finding)
        db.session.commit()

        pdf_path = os.path.join(tmp_path, "test_report.pdf")
        generated_file = PDFReportGenerator.generate_scan_report(scan, pdf_path)

        assert os.path.exists(generated_file)
        assert os.path.getsize(generated_file) > 1000
