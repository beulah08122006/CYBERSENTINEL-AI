from datetime import datetime, timezone
from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.models import (
    AgentFinding,
    Incident,
    InvestigationLog,
    ResponseAction,
    ResponseApproval,
    ThreatIndicator,
)

settings = get_settings()


def generate_incident_pdf_report(db: Session, incident: Incident) -> Path:
    """Generate a formal SOC incident investigation & response PDF using ReportLab."""
    out_dir = settings.reports_output_path
    out_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = out_dir / f"{incident.incident_code}_report.pdf"

    findings = db.query(AgentFinding).filter(AgentFinding.incident_id == incident.id).all()
    logs = (
        db.query(InvestigationLog)
        .filter(InvestigationLog.incident_id == incident.id)
        .order_by(InvestigationLog.event_timestamp.asc())
        .all()
    )
    actions = db.query(ResponseAction).filter(ResponseAction.incident_id == incident.id).all()
    approvals = (
        db.query(ResponseApproval)
        .filter(ResponseApproval.incident_id == incident.id)
        .order_by(ResponseApproval.created_at.asc())
        .all()
    )
    indicators = db.query(ThreatIndicator).filter(ThreatIndicator.related_incident_id == incident.id).all()

    doc = SimpleDocTemplate(str(pdf_path), pagesize=letter, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "SOCTitle",
        parent=styles["Heading1"],
        fontSize=15,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    section_style = ParagraphStyle(
        "SOCSection",
        parent=styles["Heading2"],
        fontSize=11,
        textColor=colors.HexColor("#1E3A8A"),
        spaceBefore=10,
        spaceAfter=4,
    )

    story = [
        Paragraph(f"CYBERSENTINEL AI — INCIDENT INVESTIGATION REPORT ({incident.incident_code})", title_style),
        Paragraph(
            f"Generated UTC: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
            styles["Normal"],
        ),
        Spacer(1, 8),
    ]

    meta_table = Table(
        [
            ["Incident Code", incident.incident_code, "Severity", incident.severity.upper()],
            ["Category", incident.category.upper(), "Status", incident.status.upper()],
            ["Risk Score", f"{incident.risk_score}/100", "Confidence", f"{round(incident.confidence_score * 100, 1)}%"],
        ],
        colWidths=[100, 160, 100, 160],
    )
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E2E8F0")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#E2E8F0")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94A3B8")),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.extend([meta_table, Spacer(1, 8)])

    story.append(Paragraph("1. Executive Summary & Risk Methodology", section_style))
    story.append(Paragraph(f"<b>Title:</b> {incident.title}", styles["Normal"]))
    story.append(Paragraph(incident.description, styles["Normal"]))
    if incident.risk_breakdown_json:
        story.append(Paragraph(f"<b>Risk Breakdown:</b> {incident.risk_breakdown_json}", styles["Normal"]))

    story.append(Paragraph("2. Machine Learning Predictions & MITRE ATT&CK", section_style))
    if incident.ml_summary_json:
        story.append(Paragraph(f"<b>ML Evaluation:</b> {incident.ml_summary_json}", styles["Normal"]))
    else:
        story.append(Paragraph("No ML summary recorded for this incident.", styles["Normal"]))
    if incident.mitre_techniques_json:
        tech_str = ", ".join(f"{t.get('technique_id')} ({t.get('name')})" for t in incident.mitre_techniques_json)
        story.append(Paragraph(f"<b>Observed MITRE ATT&CK Techniques:</b> {tech_str}", styles["Normal"]))

    story.append(Paragraph("3. Threat Intelligence Indicators & Sources", section_style))
    if indicators:
        for ioc in indicators:
            story.append(
                Paragraph(
                    f"• [{ioc.indicator_type.upper()}] <b>{ioc.indicator_value}</b> — {ioc.classification} "
                    f"(source_type={ioc.source_type}, provider={ioc.source_name}, blocked={ioc.is_blocked})",
                    styles["Normal"],
                )
            )
    else:
        story.append(Paragraph("No linked threat indicators recorded.", styles["Normal"]))

    story.append(Paragraph("4. Multi-Agent Specialist Findings & Evidence", section_style))
    if findings:
        for f in findings:
            evd = f.evidence_id or "EVD-N/A"
            story.append(
                Paragraph(
                    f"• <b>[{evd} | {f.agent_name}] {f.title}</b> ({f.severity.upper()}, {f.confidence_category}, "
                    f"status={f.verification_status}): {f.summary}",
                    styles["Normal"],
                )
            )
    else:
        story.append(Paragraph("No persisted agent findings recorded.", styles["Normal"]))

    story.append(Paragraph("5. Investigation Timeline", section_style))
    if logs:
        for lg in logs[:18]:
            ts = lg.event_timestamp.strftime("%Y-%m-%d %H:%M UTC")
            story.append(Paragraph(f"• [{ts}] <b>{lg.title}</b>: {lg.details}", styles["Normal"]))
    else:
        story.append(Paragraph("No timeline entries recorded.", styles["Normal"]))

    story.append(Paragraph("6. Recommended Actions & Analyst Approval History", section_style))
    if actions:
        act_rows = [["Code", "Action", "Impact", "Status"]]
        for a in actions:
            act_rows.append([a.action_code, a.title[:52], a.risk_impact.upper(), a.status.upper()])
        act_tbl = Table(act_rows, colWidths=[65, 275, 75, 105])
        act_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94A3B8")),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(act_tbl)
    else:
        story.append(Paragraph("No response actions queued.", styles["Normal"]))

    if approvals:
        story.append(Spacer(1, 6))
        story.append(Paragraph("<b>Analyst Approval Audit Decisions:</b>", styles["Normal"]))
        for ap in approvals:
            ts = ap.created_at.strftime("%Y-%m-%d %H:%M UTC")
            story.append(
                Paragraph(
                    f"• [{ts}] {ap.reviewer_username} ({ap.reviewer_role}) -> <b>{ap.decision.upper()}</b>: {ap.notes}",
                    styles["Normal"],
                )
            )

    doc.build(story)
    return pdf_path
