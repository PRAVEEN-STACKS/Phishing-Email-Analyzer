from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.units import cm
import datetime

def generate_report(email_data, content_result, url_result, sender_result, risk_result, output_path='phishing_report.pdf'):
    doc = SimpleDocTemplate(output_path, pagesize=A4,
                            rightMargin=2*cm, leftMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    styles = getSampleStyleSheet()
    story = []

    title_style = ParagraphStyle('Title', parent=styles['Title'], fontSize=18, textColor=colors.HexColor('#1a1a2e'))
    heading_style = ParagraphStyle('Heading', parent=styles['Heading2'], fontSize=13, textColor=colors.HexColor('#16213e'))
    normal_style = styles['Normal']
    small_style = ParagraphStyle('Small', parent=styles['Normal'], fontSize=9, textColor=colors.grey)

    level_colors = {'HIGH': colors.red, 'MEDIUM': colors.orange, 'LOW': colors.green}
    risk_color = level_colors.get(risk_result['level'], colors.grey)

    story.append(Paragraph("Phishing Detection Report", title_style))
    story.append(Paragraph(f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", small_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#cccccc')))
    story.append(Spacer(1, 0.4*cm))

    story.append(Paragraph("Email Summary", heading_style))
    summary_data = [
        ['Subject', email_data.get('subject', 'N/A')],
        ['Sender', email_data.get('sender', 'N/A')],
        ['Sender Domain', sender_result.get('domain', 'N/A')],
    ]
    t = Table(summary_data, colWidths=[4*cm, 13*cm])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f0f0f0')),
        ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cccccc')),
        ('PADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(t)
    story.append(Spacer(1, 0.5*cm))

    story.append(Paragraph("Risk Assessment", heading_style))
    risk_data = [
        ['Risk Score', f"{risk_result['score']} / 100"],
        ['Risk Level', risk_result['level']],
        ['Flags Triggered', ', '.join(risk_result['flags_triggered']) or 'None'],
    ]
    rt = Table(risk_data, colWidths=[4*cm, 13*cm])
    rt.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f0f0f0')),
        ('TEXTCOLOR', (1, 1), (1, 1), risk_color),
        ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
        ('FONTNAME', (1, 1), (1, 1), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cccccc')),
        ('PADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(rt)
    story.append(Spacer(1, 0.5*cm))

    def findings_section(title, findings):
        story.append(Paragraph(title, heading_style))
        if findings:
            for f in findings:
                story.append(Paragraph(f"• {f}", normal_style))
        else:
            story.append(Paragraph("No issues detected.", normal_style))
        story.append(Spacer(1, 0.4*cm))

    findings_section("Content Analysis Findings", content_result['findings'])
    findings_section("URL Analysis Findings", url_result['findings'])
    findings_section("Sender Analysis Findings", sender_result['findings'])

    if url_result['url_details']:
        story.append(Paragraph("URLs Detected", heading_style))
        for item in url_result['url_details']:
            story.append(Paragraph(f"<b>URL:</b> {item['url']}", normal_style))
            if item['issues']:
                for issue in item['issues']:
                    story.append(Paragraph(f"&nbsp;&nbsp;- {issue}", normal_style))
            else:
                story.append(Paragraph("&nbsp;&nbsp;No issues found", normal_style))
            story.append(Spacer(1, 0.2*cm))

    doc.build(story)
    print(f"\n Report saved to: {output_path}")