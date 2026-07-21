import os
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, HRFlowable
from reportlab.lib.units import inch

class PDFReportGenerator:
    @staticmethod
    def generate_scan_report(scan, output_filepath: str) -> str:
        """
        Generates a professional executive PDF report using ReportLab for a given Scan record.
        """
        os.makedirs(os.path.dirname(output_filepath), exist_ok=True)

        doc = SimpleDocTemplate(
            output_filepath,
            pagesize=letter,
            rightMargin=0.5 * inch,
            leftMargin=0.5 * inch,
            topMargin=0.5 * inch,
            bottomMargin=0.5 * inch
        )

        styles = getSampleStyleSheet()

        # Custom Styles
        title_style = ParagraphStyle(
            'CoverTitle',
            parent=styles['Heading1'],
            fontName='Helvetica-Bold',
            fontSize=22,
            leading=26,
            textColor=colors.HexColor('#0f172a'),
            spaceAfter=6
        )

        subtitle_style = ParagraphStyle(
            'CoverSubtitle',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=11,
            leading=14,
            textColor=colors.HexColor('#475569'),
            spaceAfter=15
        )

        heading_style = ParagraphStyle(
            'SectionHeading',
            parent=styles['Heading2'],
            fontName='Helvetica-Bold',
            fontSize=14,
            leading=18,
            textColor=colors.HexColor('#1e293b'),
            spaceBefore=12,
            spaceAfter=8
        )

        body_style = ParagraphStyle(
            'ReportBody',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=9.5,
            leading=13,
            textColor=colors.HexColor('#334155')
        )

        table_header_style = ParagraphStyle(
            'TableHeader',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=8.5,
            textColor=colors.white
        )

        table_cell_style = ParagraphStyle(
            'TableCell',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=8,
            leading=11,
            textColor=colors.HexColor('#1e293b')
        )

        story = []

        # 1. Header & Title Block
        story.append(Paragraph("NETGUARDIAN AI", ParagraphStyle('Brand', fontName='Helvetica-Bold', fontSize=12, textColor=colors.HexColor('#0284c7'))))
        story.append(Paragraph("Executive Network Security Audit Report", title_style))
        story.append(Paragraph(f"Subnet Target: <b>{scan.target_subnet}</b> &bull; Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}", subtitle_style))
        story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor('#0284c7'), spaceAfter=15))

        # 2. Executive Summary Metrics Box
        story.append(Paragraph("1. Executive Summary & Audit Overview", heading_style))

        risk_color = '#16a34a' # Low
        if scan.overall_risk_score > 60:
            risk_color = '#dc2626' # Critical
        elif scan.overall_risk_score > 30:
            risk_color = '#d97706' # High/Medium

        summary_data = [
            [
                Paragraph("<b>Target Subnet:</b>", body_style), Paragraph(scan.target_subnet, body_style),
                Paragraph("<b>Total Active Devices:</b>", body_style), Paragraph(str(scan.total_hosts), body_style)
            ],
            [
                Paragraph("<b>Audit Status:</b>", body_style), Paragraph(scan.status, body_style),
                Paragraph("<b>Total Open Ports:</b>", body_style), Paragraph(str(scan.open_ports_count), body_style)
            ],
            [
                Paragraph("<b>Scan Type:</b>", body_style), Paragraph(scan.scan_type, body_style),
                Paragraph("<b>Overall Posture Score:</b>", body_style),
                Paragraph(f"<font color='{risk_color}'><b>{scan.overall_risk_score}/100</b></font>", body_style)
            ]
        ]

        summary_table = Table(summary_data, colWidths=[1.5*inch, 2.0*inch, 1.8*inch, 2.2*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#f8fafc')),
            ('BORDER', (0,0), (-1,-1), 0.5, colors.HexColor('#cbd5e1')),
            ('PADDING', (0,0), (-1,-1), 6),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 15))

        # 3. Device Inventory Section
        story.append(Paragraph("2. Discovered Network Device Inventory", heading_style))

        device_headers = [
            Paragraph("IP Address", table_header_style),
            Paragraph("Hostname", table_header_style),
            Paragraph("MAC Address", table_header_style),
            Paragraph("Vendor", table_header_style),
            Paragraph("Status", table_header_style),
            Paragraph("Open Ports", table_header_style)
        ]

        device_rows = [device_headers]
        for dev in scan.devices:
            device_rows.append([
                Paragraph(dev.ip_address, table_cell_style),
                Paragraph(dev.hostname or 'Unknown', table_cell_style),
                Paragraph(dev.mac_address or 'N/A', table_cell_style),
                Paragraph(dev.vendor or 'Unknown', table_cell_style),
                Paragraph(dev.status.capitalize(), table_cell_style),
                Paragraph(str(len(dev.ports)), table_cell_style)
            ])

        dev_table = Table(device_rows, colWidths=[1.2*inch, 1.8*inch, 1.5*inch, 1.3*inch, 0.8*inch, 0.9*inch])
        dev_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1e293b')),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#cbd5e1')),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#f1f5f9')]),
            ('PADDING', (0,0), (-1,-1), 5),
        ]))
        story.append(dev_table)
        story.append(Spacer(1, 15))

        # 4. Security Findings & Remediation Section
        story.append(Paragraph("3. Security Risk Findings & Remediation Roadmap", heading_style))

        finding_headers = [
            Paragraph("Severity", table_header_style),
            Paragraph("Host / Device", table_header_style),
            Paragraph("Finding Title", table_header_style),
            Paragraph("Actionable Remediation Advice", table_header_style)
        ]

        finding_rows = [finding_headers]
        total_findings_count = 0

        for dev in scan.devices:
            for f in dev.findings:
                total_findings_count += 1
                sev_color = '#dc2626' if f.severity == 'Critical' else ('#ea580c' if f.severity == 'High' else '#d97706')
                finding_rows.append([
                    Paragraph(f"<font color='{sev_color}'><b>{f.severity}</b></font>", table_cell_style),
                    Paragraph(f"<b>{dev.ip_address}</b><br/>{dev.hostname or ''}", table_cell_style),
                    Paragraph(f.title, table_cell_style),
                    Paragraph(f.remediation, table_cell_style)
                ])

        if total_findings_count == 0:
            story.append(Paragraph("<i>No security vulnerabilities or risky unencrypted services were identified during this network audit session.</i>", body_style))
        else:
            finding_table = Table(finding_rows, colWidths=[0.9*inch, 1.4*inch, 2.2*inch, 3.0*inch])
            finding_table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#0f172a')),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#cbd5e1')),
                ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#f8fafc')]),
                ('PADDING', (0,0), (-1,-1), 5),
                ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ]))
            story.append(finding_table)

        story.append(Spacer(1, 20))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#cbd5e1'), spaceAfter=10))
        story.append(Paragraph("<b>Confidentiality Note:</b> This report is generated by NetGuardian AI for authorized network auditing purposes only. Unauthorized distribution is prohibited.", ParagraphStyle('Foot', parent=body_style, fontSize=7.5, textColor=colors.HexColor('#94a3b8'))))

        doc.build(story)
        return output_filepath
