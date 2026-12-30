import os

from app.extensions import db
from app.models.device import Device
from app.models.finding import Finding
from app.models.port import Port
from app.models.scan import Scan
from app.services.pdf_service import PDFReportGenerator
from app.services.report_service import generate_report_file


def test_pdf_and_multiformat_report_generation_xml_safe(app, tmp_path):
    with app.app_context():
        scan = Scan(
            user_id=1,
            target_subnet='192.168.10.0/24',
            status='Completed',
            total_hosts=1,
            open_ports_count=1,
            overall_risk_score=65,
            health_score=35,
            security_grade='F',
        )
        db.session.add(scan)
        db.session.flush()

        # Deliberately include ReportLab XML markup characters to verify safe_xml escaping!
        dev = Device(
            scan_id=scan.id,
            ip_address='192.168.10.50',
            hostname='<script>alert(1)</script> & "host"',
            mac_address='00:11:22:33:44:55',
            vendor='TestCorp <b>Injected</b>',
            status='online',
            risk_score=80,
        )
        db.session.add(dev)
        db.session.flush()

        db.session.add(Port(
            device_id=dev.id, port_number=23, protocol='tcp',
            service_name='telnet', service_version='<font color="red">EvilBanner</font>', state='open',
        ))
        db.session.add(Finding(
            device_id=dev.id, severity='Critical',
            title='Unencrypted Telnet <test> & exposure',
            description='Telnet sends creds in cleartext.',
            remediation='Disable Telnet & switch to SSH.',
            cve_reference='CVE-2017-0144', cvss_score=9.8, epss_score=0.97, is_kev=True, priority_score=98.0,
            nist_control='PR.DS-2', cis_control='CIS v8 4.8', mitre_id='T1040',
        ))
        db.session.commit()

        pdf_path = os.path.join(tmp_path, 'safe_report.pdf')
        generated = PDFReportGenerator.generate_scan_report(scan, pdf_path)
        assert os.path.exists(generated)
        assert os.path.getsize(generated) > 1500

        for fmt in ('html', 'json', 'csv', 'sarif'):
            meta = generate_report_file(scan, tmp_path, fmt)
            assert os.path.exists(meta['filepath'])
            assert len(meta['sha256']) == 64
            assert meta['size'] > 100
