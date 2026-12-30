"""
Multi-Format Executive Security Report Generator:
- Publication-grade ReportLab PDF (cover banner, vector charts, CVE/EPSS/KEV table,
  NIST CSF 2.0 compliance matrix, Wi-Fi Cloud summary, XML-escaped safe rendering!)
- Standalone Self-Contained Dark HTML Report
- Structured JSON Telemetry Export
- CSV Findings & Inventory Export
- SARIF 2.1.0 Static/Security Analysis Interchange Format
Every generated artifact is stamped with a SHA-256 integrity checksum.
"""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reportlab.graphics.charts.barcharts import HorizontalBarChart
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.services.risk_engine import aggregate_compliance_posture
from app.utils.security import safe_xml


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


class PDFReportGenerator:
    """Upgraded executive PDF builder with embedded vector graphics and XML injection safety."""

    @staticmethod
    def generate_scan_report(scan, output_filepath: str, wifi_snapshot=None) -> str:
        out_path = Path(output_filepath)
        out_path.parent.mkdir(parents=True, exist_ok=True)

        doc = SimpleDocTemplate(
            str(out_path),
            pagesize=letter,
            rightMargin=0.55 * inch,
            leftMargin=0.55 * inch,
            topMargin=0.5 * inch,
            bottomMargin=0.55 * inch,
            title=f'NetGuardian AI Audit Report - {scan.target_subnet}',
            author='NetGuardian AI v2.0',
        )

        styles = getSampleStyleSheet()
        brand_style = ParagraphStyle('Brand', fontName='Helvetica-Bold', fontSize=11, textColor=colors.HexColor('#0ea5e9'), spaceAfter=4)
        cover_title = ParagraphStyle('CoverTitle', fontName='Helvetica-Bold', fontSize=26, leading=32, textColor=colors.HexColor('#0f172a'), spaceAfter=8)
        subtitle = ParagraphStyle('Sub', fontName='Helvetica', fontSize=11, leading=15, textColor=colors.HexColor('#475569'), spaceAfter=14)
        h2 = ParagraphStyle('H2', fontName='Helvetica-Bold', fontSize=13.5, leading=17, textColor=colors.HexColor('#0f172a'), spaceBefore=14, spaceAfter=6)
        body = ParagraphStyle('Body', fontName='Helvetica', fontSize=9, leading=12.5, textColor=colors.HexColor('#334155'))
        th = ParagraphStyle('TH', fontName='Helvetica-Bold', fontSize=8, leading=10, textColor=colors.white)
        td = ParagraphStyle('TD', fontName='Helvetica', fontSize=7.5, leading=10, textColor=colors.HexColor('#1e293b'))

        all_findings = [f for d in scan.devices for f in d.findings]
        comp = aggregate_compliance_posture(all_findings)
        gen_ts = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')

        health = getattr(scan, 'health_score', max(0, 100 - (scan.overall_risk_score or 0)))
        grade = getattr(scan, 'security_grade', 'A')
        crit = sum(1 for f in all_findings if f.severity == 'Critical')
        high = sum(1 for f in all_findings if f.severity == 'High')
        med = sum(1 for f in all_findings if f.severity == 'Medium')
        low = sum(1 for f in all_findings if f.severity == 'Low')
        kev = sum(1 for f in all_findings if getattr(f, 'is_kev', False))

        story: list[Any] = []

        # === COVER HEADER ===
        story.append(Paragraph('NETGUARDIAN AI v2.0 &bull; DEFENSIVE SECURITY OPERATIONS', brand_style))
        story.append(Paragraph('Executive Network &amp; Wi-Fi<br/>Security Posture Report', cover_title))
        sim_note = ' &bull; <b>[CAMPUS LAB SIMULATION]</b>' if getattr(scan, 'is_simulation', False) else ''
        story.append(Paragraph(
            f'Target Scope: <b>{safe_xml(scan.target_subnet)}</b> &bull; Scan #{scan.id} &bull; Generated {gen_ts}{sim_note}',
            subtitle,
        ))
        story.append(HRFlowable(width='100%', thickness=2.2, color=colors.HexColor('#0284c7'), spaceAfter=14))

        # KPI Summary Strip
        health_hex = '#10b981' if health >= 75 else ('#f59e0b' if health >= 55 else '#ef4444')
        kpi_data = [[
            Paragraph(f"<font size='7' color='#64748b'>HEALTH SCORE</font><br/><font size='20' color='{health_hex}'><b>{health}/100 ({safe_xml(grade)})</b></font>", body),
            Paragraph(f"<font size='7' color='#64748b'>ACTIVE HOSTS</font><br/><font size='20' color='#0f172a'><b>{scan.total_hosts}</b></font>", body),
            Paragraph(f"<font size='7' color='#64748b'>OPEN PORTS</font><br/><font size='20' color='#0284c7'><b>{scan.open_ports_count}</b></font>", body),
            Paragraph(f"<font size='7' color='#64748b'>CRITICAL / KEV</font><br/><font size='20' color='#dc2626'><b>{crit} / {kev}</b></font>", body),
        ]]
        kpi_table = Table(kpi_data, colWidths=[2.0 * inch, 1.65 * inch, 1.65 * inch, 2.0 * inch])
        kpi_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8fafc')),
            ('BOX', (0, 0), (-1, -1), 0.75, colors.HexColor('#cbd5e1')),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
            ('PADDING', (0, 0), (-1, -1), 10),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(kpi_table)
        story.append(Spacer(1, 14))

        # === SECTION 1: VISUAL RISK & COMPLIANCE CHARTS ===
        story.append(Paragraph('1. Risk Severity &amp; NIST CSF 2.0 Posture Overview', h2))

        # Vector Donut/Pie Chart
        pie_drawing = Drawing(240, 145)
        pie_drawing.add(String(120, 130, 'Findings by Severity', textAnchor='middle', fontName='Helvetica-Bold', fontSize=9, fillColor=colors.HexColor('#1e293b')))
        pie = Pie()
        pie.x = 65
        pie.y = 18
        pie.width = 100
        pie.height = 100
        counts = [crit, high, med, low]
        if sum(counts) > 0:
            pie.data = counts
            pie.labels = [f'C:{crit}', f'H:{high}', f'M:{med}', f'L:{low}']
            for idx, col in enumerate(['#ef4444', '#f97316', '#eab308', '#10b981']):
                pie.slices[idx].fillColor = colors.HexColor(col)
                pie.slices[idx].strokeColor = colors.white
                pie.slices[idx].strokeWidth = 1
        else:
            pie.data = [1]
            pie.labels = ['Clean']
            pie.slices[0].fillColor = colors.HexColor('#10b981')
        pie_drawing.add(pie)

        # Vector NIST CSF 2.0 Bar Chart
        bar_drawing = Drawing(285, 145)
        bar_drawing.add(String(142, 130, 'NIST CSF 2.0 Function Scores (%)', textAnchor='middle', fontName='Helvetica-Bold', fontSize=9, fillColor=colors.HexColor('#1e293b')))
        bc = HorizontalBarChart()
        bc.x = 65
        bc.y = 20
        bc.height = 95
        bc.width = 195
        nist_order = ['RC', 'RS', 'DE', 'PR', 'ID', 'GV']
        bc.data = [[comp['nist'][k]['score'] for k in nist_order]]
        bc.categoryAxis.categoryNames = [comp['nist'][k]['label'] for k in nist_order]
        bc.valueAxis.valueMin = 0
        bc.valueAxis.valueMax = 100
        bc.bars[0].fillColor = colors.HexColor('#0284c7')
        bc.bars[0].strokeColor = None
        bc.categoryAxis.labels.fontSize = 7.5
        bc.valueAxis.labels.fontSize = 7
        bar_drawing.add(bc)

        chart_row = Table([[pie_drawing, bar_drawing]], colWidths=[3.4 * inch, 3.9 * inch])
        chart_row.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8fafc')),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ]))
        story.append(chart_row)
        story.append(Spacer(1, 10))

        # Optional Wi-Fi Cloud Summary
        if wifi_snapshot is not None:
            story.append(Paragraph('2. Wireless Cloud Health Snapshot', h2))
            w_rows = [[
                Paragraph(f'<b>SSID:</b> {safe_xml(wifi_snapshot.ssid or "N/A")}', body),
                Paragraph(f'<b>Band/Ch:</b> {safe_xml(wifi_snapshot.band or "N/A")} / Ch {wifi_snapshot.channel or "N/A"}', body),
                Paragraph(f'<b>Auth:</b> {safe_xml(wifi_snapshot.authentication or "N/A")}', body),
                Paragraph(f'<b>Wi-Fi Health:</b> <b>{wifi_snapshot.health_score}/100</b>', body),
            ]]
            wt = Table(w_rows, colWidths=[1.9 * inch, 1.8 * inch, 2.0 * inch, 1.6 * inch])
            wt.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#eff6ff')),
                ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#93c5fd')),
                ('PADDING', (0, 0), (-1, -1), 7),
            ]))
            story.append(wt)
            story.append(Spacer(1, 10))

        # === ASSET INVENTORY TABLE ===
        story.append(Paragraph('3. Discovered Network Asset Inventory', h2))
        dev_rows = [[
            Paragraph('IP Address', th), Paragraph('Hostname / Role', th), Paragraph('MAC / Vendor', th),
            Paragraph('OS Guess', th), Paragraph('Ports', th), Paragraph('Risk', th),
        ]]
        for d in scan.devices:
            d_risk = getattr(d, 'risk_score', 0)
            rc = '#dc2626' if d_risk >= 65 else ('#d97706' if d_risk >= 35 else '#059669')
            dev_rows.append([
                Paragraph(f'<b>{safe_xml(d.ip_address)}</b>', td),
                Paragraph(f'{safe_xml(d.hostname or "Unknown")}<br/><font color="#64748b">{safe_xml(getattr(d, "device_type", ""))}</font>', td),
                Paragraph(f'{safe_xml(d.mac_address or "N/A")}<br/><font color="#64748b">{safe_xml((d.vendor or "Unknown")[:34])}</font>', td),
                Paragraph(safe_xml((getattr(d, 'os_guess', '') or 'Unknown')[:24]), td),
                Paragraph(str(len(d.ports)), td),
                Paragraph(f'<font color="{rc}"><b>{d_risk}/100</b></font>', td),
            ])
        if len(dev_rows) == 1:
            story.append(Paragraph('<i>No active hosts discovered on target subnet.</i>', body))
        else:
            dt = Table(dev_rows, colWidths=[1.05 * inch, 1.85 * inch, 1.8 * inch, 1.15 * inch, 0.55 * inch, 0.9 * inch], repeatRows=1)
            dt.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')),
                ('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#cbd5e1')),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f1f5f9')]),
                ('PADDING', (0, 0), (-1, -1), 5),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ]))
            story.append(dt)

        story.append(PageBreak())

        # === FINDINGS & CVE/EPSS/KEV PRIORITIZATION ===
        story.append(Paragraph('4. Prioritized Security Findings &amp; Remediation Roadmap', h2))
        f_rows = [[
            Paragraph('Severity', th), Paragraph('Host / CVE', th), Paragraph('Finding &amp; Evidence', th),
            Paragraph('Control', th), Paragraph('Remediation Guidance', th),
        ]]
        sorted_findings = sorted(
            [(d, f) for d in scan.devices for f in d.findings],
            key=lambda pair: (not getattr(pair[1], 'is_kev', False), -(getattr(pair[1], 'priority_score', 0) or 0)),
        )
        for d, f in sorted_findings[:80]:
            sc = '#dc2626' if f.severity == 'Critical' else ('#ea580c' if f.severity == 'High' else ('#b45309' if f.severity == 'Medium' else '#059669'))
            kev_tag = '<br/><font color="#dc2626"><b>CISA KEV</b></font>' if getattr(f, 'is_kev', False) else ''
            cve_str = safe_xml(getattr(f, 'cve_reference', '') or 'Config/Exposure')
            evid = safe_xml((getattr(f, 'evidence', '') or '')[:80])
            ctrl = safe_xml(f"{getattr(f, 'nist_control', '') or 'PR'} / {getattr(f, 'mitre_id', '') or 'T1046'}")
            f_rows.append([
                Paragraph(f'<font color="{sc}"><b>{safe_xml(f.severity)}</b></font>{kev_tag}', td),
                Paragraph(f'<b>{safe_xml(d.ip_address)}</b><br/>{cve_str}', td),
                Paragraph(f'<b>{safe_xml(f.title)}</b>' + (f'<br/><font color="#64748b">{evid}</font>' if evid else ''), td),
                Paragraph(ctrl, td),
                Paragraph(safe_xml((f.remediation or '')[:260]), td),
            ])
        if len(f_rows) == 1:
            story.append(Paragraph('<i>No vulnerabilities or risky exposures identified during this audit.</i>', body))
        else:
            ft = Table(f_rows, colWidths=[0.78 * inch, 1.05 * inch, 2.15 * inch, 0.92 * inch, 2.4 * inch], repeatRows=1)
            ft.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')),
                ('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#cbd5e1')),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')]),
                ('PADDING', (0, 0), (-1, -1), 4.5),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ]))
            story.append(ft)

        story.append(Spacer(1, 18))
        story.append(HRFlowable(width='100%', thickness=0.8, color=colors.HexColor('#cbd5e1'), spaceAfter=8))
        story.append(Paragraph(
            f'<b>Legal Notice:</b> Generated by NetGuardian AI v2.0 strictly for authorized defensive auditing. '
            f'Compliance Score (NIST CSF 2.0): <b>{comp["overall_compliance_score"]}%</b> &bull; Engine: {safe_xml(getattr(scan, "engine_used", "NetGuardian"))}',
            ParagraphStyle('Foot', fontName='Helvetica', fontSize=7.5, leading=10, textColor=colors.HexColor('#64748b')),
        ))

        doc.build(story)
        return str(out_path)


def generate_report_file(scan, reports_dir: Path | str, fmt: str = 'pdf', wifi_snapshot=None) -> dict[str, Any]:
    """Generates PDF, HTML, JSON, CSV, or SARIF 2.1.0 report and returns metadata + SHA-256."""
    fmt = fmt.lower().strip()
    if fmt not in ('pdf', 'html', 'json', 'csv', 'sarif'):
        raise ValueError(f'Unsupported report format: {fmt}')

    out_dir = Path(reports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
    ext = 'sarif.json' if fmt == 'sarif' else fmt
    filename = f'netguardian_scan_{scan.id}_{ts}.{ext}'
    filepath = out_dir / filename

    if fmt == 'pdf':
        PDFReportGenerator.generate_scan_report(scan, str(filepath), wifi_snapshot=wifi_snapshot)
    elif fmt == 'json':
        payload = _build_json_payload(scan, wifi_snapshot)
        filepath.write_text(json.dumps(payload, indent=2), encoding='utf-8')
    elif fmt == 'csv':
        filepath.write_text(_build_csv_payload(scan), encoding='utf-8')
    elif fmt == 'sarif':
        filepath.write_text(json.dumps(_build_sarif_payload(scan), indent=2), encoding='utf-8')
    elif fmt == 'html':
        filepath.write_text(_build_html_payload(scan, wifi_snapshot), encoding='utf-8')

    return {
        'filename': filename,
        'filepath': str(filepath),
        'format': fmt,
        'sha256': _sha256_file(filepath),
        'size': filepath.stat().st_size,
    }


def _build_json_payload(scan, wifi_snapshot=None) -> dict[str, Any]:
    all_findings = [f for d in scan.devices for f in d.findings]
    return {
        'tool': 'NetGuardian AI v2.0',
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'scan': scan.to_summary_dict(),
        'compliance': aggregate_compliance_posture(all_findings),
        'wifi_snapshot': wifi_snapshot.to_dict() if wifi_snapshot else None,
        'devices': [d.to_dict(include_relations=True) for d in scan.devices],
    }


def _build_csv_payload(scan) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        'Scan ID', 'Target Subnet', 'Host IP', 'Hostname', 'MAC', 'Vendor',
        'Device Type', 'Severity', 'CISA KEV', 'CVSS', 'EPSS', 'Priority',
        'CVE', 'MITRE', 'NIST', 'CIS', 'Status', 'Title', 'Remediation',
    ])
    for d in scan.devices:
        for f in d.findings:
            writer.writerow([
                scan.id, scan.target_subnet, d.ip_address, d.hostname, d.mac_address, d.vendor,
                getattr(d, 'device_type', ''), f.severity, getattr(f, 'is_kev', False),
                getattr(f, 'cvss_score', 0), getattr(f, 'epss_score', 0), getattr(f, 'priority_score', 0),
                f.cve_reference or '', getattr(f, 'mitre_id', '') or '', getattr(f, 'nist_control', '') or '',
                getattr(f, 'cis_control', '') or '', getattr(f, 'status', 'Open'), f.title, f.remediation,
            ])
    return buf.getvalue()


def _build_sarif_payload(scan) -> dict[str, Any]:
    """Produces OASIS SARIF 2.1.0 compliant security interchange document."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    level_map = {'Critical': 'error', 'High': 'error', 'Medium': 'warning', 'Low': 'note'}

    for d in scan.devices:
        for f in d.findings:
            rule_id = f.cve_reference or f'NG-{f.id}'
            if rule_id not in rules:
                rules[rule_id] = {
                    'id': rule_id,
                    'name': f.title[:80],
                    'shortDescription': {'text': f.title},
                    'fullDescription': {'text': f.description},
                    'help': {'text': f.remediation},
                    'properties': {
                        'security-severity': str(getattr(f, 'cvss_score', 5.0) or 5.0),
                        'tags': [getattr(f, 'category', 'security'), getattr(f, 'nist_control', '') or 'NIST'],
                    },
                }
            results.append({
                'ruleId': rule_id,
                'level': level_map.get(f.severity, 'warning'),
                'message': {'text': f"{f.title} on {d.ip_address} ({d.hostname or 'unknown'}): {f.description}"},
                'locations': [{
                    'physicalLocation': {
                        'artifactLocation': {'uri': f'host://{d.ip_address}'},
                    }
                }],
            })

    return {
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
        'version': '2.1.0',
        'runs': [{
            'tool': {'driver': {'name': 'NetGuardian AI', 'version': '2.0.0', 'rules': list(rules.values())}},
            'results': results,
        }],
    }


def _build_html_payload(scan, wifi_snapshot=None) -> str:
    esc = html.escape
    rows = []
    for d in scan.devices:
        for f in sorted(d.findings, key=lambda x: -(getattr(x, 'priority_score', 0) or 0)):
            sev_cls = f.severity.lower()
            rows.append(
                f'<tr><td><span class="badge {esc(sev_cls)}">{esc(f.severity)}</span>'
                f'{" <span class=\"badge kev\">KEV</span>" if getattr(f, "is_kev", False) else ""}</td>'
                f'<td><code>{esc(d.ip_address)}</code></td>'
                f'<td><strong>{esc(f.title)}</strong><div class="muted">{esc(f.cve_reference or "")}</div></td>'
                f'<td>{esc(str(getattr(f, "cvss_score", 0)))} / {esc(str(round((getattr(f, "epss_score", 0) or 0)*100)))}%</td>'
                f'<td class="muted">{esc(f.remediation)}</td></tr>'
            )
    rows_html = '\n'.join(rows) or '<tr><td colspan="5">No findings recorded.</td></tr>'
    health = getattr(scan, 'health_score', max(0, 100 - (scan.overall_risk_score or 0)))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>NetGuardian AI Report #{scan.id}</title>
<style>
body{{margin:0;padding:32px;background:#090d16;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif}}
.wrap{{max-width:1100px;margin:auto}}
.hdr{{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #1e293b;padding-bottom:16px;margin-bottom:24px}}
.kpis{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:24px}}
.kpi{{background:#111827;border:1px solid #1e293b;border-radius:12px;padding:16px}}
.kpi .lbl{{font-size:11px;color:#94a3b8;text-transform:uppercase;letter-spacing:.08em}}
.kpi .val{{font-size:28px;font-weight:800;margin-top:6px;color:#38bdf8}}
table{{width:100%;border-collapse:collapse;background:#111827;border:1px solid #1e293b;border-radius:12px;overflow:hidden}}
th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid #1e293b;font-size:13px;vertical-align:top}}
th{{background:#1e293b;color:#cbd5e1;font-size:11px;text-transform:uppercase}}
.badge{{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:700}}
.critical{{background:#450a0a;color:#fca5a5}}.high{{background:#431407;color:#fdba74}}
.medium{{background:#422006;color:#fde047}}.low{{background:#052e16;color:#86efac}}
.kev{{background:#7f1d1d;color:#fecaca}}.muted{{color:#94a3b8;font-size:12px}}
code{{background:#0f172a;color:#38bdf8;padding:2px 6px;border-radius:4px}}
</style></head><body><div class="wrap">
<div class="hdr"><div><div style="color:#38bdf8;font-weight:700;font-size:12px">NETGUARDIAN AI v2.0</div>
<h1 style="margin:4px 0">Security Audit Report: {esc(scan.target_subnet)}</h1>
<div class="muted">Scan #{scan.id} &bull; Grade {esc(getattr(scan, 'security_grade', 'A'))} &bull; Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</div></div></div>
<div class="kpis">
<div class="kpi"><div class="lbl">Health Score</div><div class="val">{health}/100</div></div>
<div class="kpi"><div class="lbl">Hosts Discovered</div><div class="val">{scan.total_hosts}</div></div>
<div class="kpi"><div class="lbl">Open Ports</div><div class="val">{scan.open_ports_count}</div></div>
<div class="kpi"><div class="lbl">Total Findings</div><div class="val">{len(rows) if rows else 0}</div></div>
</div>
<table><thead><tr><th>Severity</th><th>Host</th><th>Finding / CVE</th><th>CVSS / EPSS</th><th>Remediation</th></tr></thead>
<tbody>{rows_html}</tbody></table></div></body></html>"""
