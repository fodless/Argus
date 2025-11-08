"""
PDF and export report generation service.
"""
from typing import List, Dict, Any
from datetime import datetime
from io import BytesIO
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak, Image
from reportlab.platypus.flowables import HRFlowable
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
from reportlab.pdfgen import canvas
from app.models.scan import Scan
from app.models.vulnerability import Vulnerability, Severity
import csv
import json
import logging

logger = logging.getLogger(__name__)


class ReportGenerator:
    """
    Service for generating PDF, CSV, and JSON reports.
    """

    def __init__(self, scan: Scan, vulnerabilities: List[Vulnerability]):
        """
        Initialize report generator.

        Args:
            scan: Scan object
            vulnerabilities: List of vulnerabilities
        """
        self.scan = scan
        self.vulnerabilities = vulnerabilities
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()

    def _setup_custom_styles(self):
        """Set up custom paragraph styles."""
        # Title style
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1e40af'),
            spaceAfter=30,
            alignment=TA_CENTER
        ))

        # Heading style
        self.styles.add(ParagraphStyle(
            name='CustomHeading',
            parent=self.styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#1e40af'),
            spaceAfter=12,
            spaceBefore=12
        ))

        # Body style
        self.styles.add(ParagraphStyle(
            name='CustomBody',
            parent=self.styles['BodyText'],
            fontSize=10,
            leading=14
        ))

    def generate_pdf(self) -> BytesIO:
        """
        Generate PDF report.

        Returns:
            BytesIO buffer containing PDF
        """
        logger.info(f"Generating PDF report for scan {self.scan.id}")

        buffer = BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=72,
            leftMargin=72,
            topMargin=72,
            bottomMargin=18,
        )

        # Build story
        story = []

        # Title Page
        story.append(Spacer(1, 2 * inch))
        story.append(Paragraph("Argus Vulnerability Scan Report", self.styles['CustomTitle']))
        story.append(Spacer(1, 0.5 * inch))

        # Scan Summary Table
        summary_data = [
            ['Target URL:', self.scan.target_url],
            ['Scan Type:', self.scan.scan_type.value.title()],
            ['Status:', self.scan.status.value.title()],
            ['Started:', self.scan.started_at.strftime('%Y-%m-%d %H:%M:%S') if self.scan.started_at else 'N/A'],
            ['Completed:', self.scan.completed_at.strftime('%Y-%m-%d %H:%M:%S') if self.scan.completed_at else 'N/A'],
            ['Duration:', f"{self.scan.duration_seconds:.0f} seconds" if self.scan.duration_seconds else 'N/A'],
        ]

        summary_table = Table(summary_data, colWidths=[2 * inch, 4 * inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f3f4f6')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))

        story.append(summary_table)
        story.append(Spacer(1, 0.5 * inch))

        # Risk Score Section
        story.append(Paragraph("Risk Assessment", self.styles['CustomHeading']))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#e5e7eb')))
        story.append(Spacer(1, 0.2 * inch))

        risk_color = self._get_risk_color(self.scan.risk_score)
        risk_text = f"<font color='{risk_color}' size='36'><b>{self.scan.risk_score}</b></font>"
        story.append(Paragraph(risk_text, self.styles['CustomBody']))
        story.append(Spacer(1, 0.1 * inch))
        story.append(Paragraph(f"Risk Level: <b>{self._get_risk_level(self.scan.risk_score)}</b>", self.styles['CustomBody']))
        story.append(Spacer(1, 0.3 * inch))

        # Vulnerability Summary
        vuln_summary_data = [
            ['Severity', 'Count'],
            ['Critical', str(self.scan.critical_count)],
            ['High', str(self.scan.high_count)],
            ['Medium', str(self.scan.medium_count)],
            ['Low', str(self.scan.low_count)],
            ['Info', str(self.scan.info_count)],
        ]

        vuln_table = Table(vuln_summary_data, colWidths=[3 * inch, 1.5 * inch])
        vuln_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e40af')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
        ]))

        story.append(vuln_table)
        story.append(PageBreak())

        # Detailed Findings
        if self.vulnerabilities:
            story.append(Paragraph("Detailed Findings", self.styles['CustomHeading']))
            story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#e5e7eb')))
            story.append(Spacer(1, 0.2 * inch))

            # Group by severity
            severity_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
            grouped_vulns = {s: [] for s in severity_order}

            for vuln in self.vulnerabilities:
                grouped_vulns[vuln.severity].append(vuln)

            # Add vulnerabilities by severity
            for severity in severity_order:
                vulns = grouped_vulns[severity]
                if not vulns:
                    continue

                # Severity header
                severity_color = self._get_severity_color(severity)
                story.append(Spacer(1, 0.2 * inch))
                story.append(Paragraph(
                    f"<font color='{severity_color}'><b>{severity.value.upper()} Severity ({len(vulns)})</b></font>",
                    self.styles['Heading3']
                ))
                story.append(Spacer(1, 0.1 * inch))

                for vuln in vulns:
                    # Vulnerability details
                    story.append(Paragraph(f"<b>{vuln.title}</b>", self.styles['CustomBody']))
                    story.append(Spacer(1, 0.05 * inch))

                    details = [
                        f"<b>Type:</b> {vuln.vuln_type.value.replace('_', ' ').title()}",
                        f"<b>Affected URL:</b> {vuln.affected_url}",
                    ]

                    if vuln.cwe_id:
                        details.append(f"<b>CWE ID:</b> {vuln.cwe_id}")
                    if vuln.cvss_score:
                        details.append(f"<b>CVSS Score:</b> {vuln.cvss_score}")

                    for detail in details:
                        story.append(Paragraph(detail, self.styles['CustomBody']))

                    story.append(Spacer(1, 0.1 * inch))
                    story.append(Paragraph(f"<b>Description:</b> {vuln.description}", self.styles['CustomBody']))

                    if vuln.evidence:
                        story.append(Spacer(1, 0.05 * inch))
                        story.append(Paragraph("<b>Evidence:</b>", self.styles['CustomBody']))
                        evidence_text = vuln.evidence.replace('\n', '<br/>')[:500]  # Limit length
                        story.append(Paragraph(f"<font face='Courier' size='8'>{evidence_text}</font>", self.styles['CustomBody']))

                    story.append(Spacer(1, 0.05 * inch))
                    story.append(Paragraph(f"<b>Remediation:</b> {vuln.remediation}", self.styles['CustomBody']))
                    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.lightgrey))
                    story.append(Spacer(1, 0.15 * inch))

        else:
            story.append(Paragraph("No vulnerabilities found!", self.styles['CustomBody']))

        # Footer
        story.append(Spacer(1, 0.5 * inch))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.grey))
        story.append(Spacer(1, 0.1 * inch))
        footer_text = f"Generated by Argus Vulnerability Scanner on {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC"
        story.append(Paragraph(footer_text, self.styles['Normal']))

        # Build PDF
        doc.build(story)
        buffer.seek(0)

        logger.info(f"PDF report generated for scan {self.scan.id}")
        return buffer

    def generate_json(self) -> str:
        """
        Generate JSON report.

        Returns:
            JSON string
        """
        report = {
            'scan': {
                'id': str(self.scan.id),
                'target_url': self.scan.target_url,
                'scan_type': self.scan.scan_type.value,
                'status': self.scan.status.value,
                'risk_score': self.scan.risk_score,
                'created_at': self.scan.created_at.isoformat(),
                'started_at': self.scan.started_at.isoformat() if self.scan.started_at else None,
                'completed_at': self.scan.completed_at.isoformat() if self.scan.completed_at else None,
                'duration_seconds': self.scan.duration_seconds,
                'vulnerability_summary': {
                    'critical': self.scan.critical_count,
                    'high': self.scan.high_count,
                    'medium': self.scan.medium_count,
                    'low': self.scan.low_count,
                    'info': self.scan.info_count,
                    'total': self.scan.total_vulnerabilities,
                }
            },
            'vulnerabilities': [
                {
                    'id': str(v.id),
                    'vuln_type': v.vuln_type.value,
                    'severity': v.severity.value,
                    'title': v.title,
                    'description': v.description,
                    'affected_url': v.affected_url,
                    'evidence': v.evidence,
                    'remediation': v.remediation,
                    'cwe_id': v.cwe_id,
                    'cvss_score': float(v.cvss_score) if v.cvss_score else None,
                    'discovered_at': v.discovered_at.isoformat(),
                }
                for v in self.vulnerabilities
            ]
        }

        return json.dumps(report, indent=2)

    def generate_csv(self) -> str:
        """
        Generate CSV report.

        Returns:
            CSV string
        """
        output = BytesIO()
        writer = csv.writer(output)

        # Header
        writer.writerow([
            'Severity',
            'Type',
            'Title',
            'Affected URL',
            'CWE ID',
            'CVSS Score',
            'Description',
            'Remediation'
        ])

        # Vulnerabilities
        for vuln in self.vulnerabilities:
            writer.writerow([
                vuln.severity.value,
                vuln.vuln_type.value,
                vuln.title,
                vuln.affected_url,
                vuln.cwe_id or '',
                vuln.cvss_score or '',
                vuln.description,
                vuln.remediation
            ])

        return output.getvalue().decode('utf-8')

    def _get_risk_color(self, risk_score: int) -> str:
        """Get color for risk score."""
        if risk_score >= 75:
            return '#ef4444'  # Red
        elif risk_score >= 50:
            return '#f97316'  # Orange
        elif risk_score >= 25:
            return '#eab308'  # Yellow
        return '#22c55e'  # Green

    def _get_risk_level(self, risk_score: int) -> str:
        """Get risk level text."""
        if risk_score >= 75:
            return 'Critical'
        elif risk_score >= 50:
            return 'High'
        elif risk_score >= 25:
            return 'Medium'
        return 'Low'

    def _get_severity_color(self, severity: Severity) -> str:
        """Get color for severity."""
        colors_map = {
            Severity.CRITICAL: '#ef4444',
            Severity.HIGH: '#f97316',
            Severity.MEDIUM: '#eab308',
            Severity.LOW: '#3b82f6',
            Severity.INFO: '#6b7280',
        }
        return colors_map.get(severity, '#6b7280')
