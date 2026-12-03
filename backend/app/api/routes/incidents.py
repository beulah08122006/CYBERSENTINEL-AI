from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session, joinedload
from app.core.websocket import ws_manager
from app.database.session import get_db
from app.models import (
    AgentExecution,
    AgentFinding,
    Incident,
    InvestigationLog,
    ResponseAction,
    ThreatIndicator,
    User,
)
from app.security.auth import get_current_user, record_audit_log, require_roles
from app.workflows.orchestrator import run_multi_agent_workflow

router = APIRouter(tags=["Incidents & Investigations"])


class StartInvestigationRequest(BaseModel):
    incident_code: Optional[str] = None
    title: Optional[str] = None
    category: str = Field(default="general", pattern="^(phishing|intrusion|malware|general)$")
    description: Optional[str] = None


class AddInvestigationNoteRequest(BaseModel):
    title: str = Field(min_length=2, max_length=255)
    details: str = Field(min_length=2, max_length=5000)


class UpdateIncidentStatusRequest(BaseModel):
    status: str = Field(pattern="^(open|investigating|contained|resolved|reopened)$")
    severity: Optional[str] = Field(default=None, pattern="^(critical|high|medium|low)$")
    assigned_username: Optional[str] = None


@router.get("/api/incidents")
def list_incidents(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    category: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Incident).options(
        joinedload(Incident.affected_asset), joinedload(Incident.assigned_to)
    )
    if severity:
        q = q.filter(Incident.severity == severity)
    if status:
        q = q.filter(Incident.status == status)
    if category:
        q = q.filter(Incident.category == category)

    rows = q.order_by(Incident.created_at.desc()).all()
    return {
        "incidents": [
            {
                "id": r.id,
                "incident_code": r.incident_code,
                "title": r.title,
                "description": r.description,
                "category": r.category,
                "severity": r.severity,
                "status": r.status,
                "risk_score": r.risk_score,
                "confidence_score": r.confidence_score,
                "affected_asset": r.affected_asset.asset_code if r.affected_asset else None,
                "assigned_to": r.assigned_to.username if r.assigned_to else None,
                "created_at": r.created_at.isoformat(),
                "updated_at": r.updated_at.isoformat(),
                "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
            }
            for r in rows
        ]
    }


@router.get("/api/incidents/{incident_id}")
def get_incident_detail(
    incident_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Incident).options(
        joinedload(Incident.affected_asset),
        joinedload(Incident.assigned_to),
    )
    if incident_id.isdigit():
        inc = q.filter(Incident.id == int(incident_id)).first()
    else:
        inc = q.filter(Incident.incident_code == incident_id.upper()).first()

    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    findings = (
        db.query(AgentFinding)
        .filter(AgentFinding.incident_id == inc.id)
        .order_by(AgentFinding.created_at.desc())
        .all()
    )
    executions = (
        db.query(AgentExecution)
        .filter(AgentExecution.incident_id == inc.id)
        .order_by(AgentExecution.started_at.asc())
        .all()
    )
    logs = (
        db.query(InvestigationLog)
        .filter(InvestigationLog.incident_id == inc.id)
        .order_by(InvestigationLog.event_timestamp.asc())
        .all()
    )
    actions = (
        db.query(ResponseAction)
        .filter(ResponseAction.incident_id == inc.id)
        .order_by(ResponseAction.created_at.desc())
        .all()
    )
    indicators = (
        db.query(ThreatIndicator)
        .filter(ThreatIndicator.related_incident_id == inc.id)
        .all()
    )

    return {
        "incident": {
            "id": inc.id,
            "incident_code": inc.incident_code,
            "title": inc.title,
            "description": inc.description,
            "category": inc.category,
            "severity": inc.severity,
            "status": inc.status,
            "risk_score": inc.risk_score,
            "confidence_score": inc.confidence_score,
            "ml_summary": inc.ml_summary_json,
            "attack_sequence": inc.attack_sequence_json or [],
            "affected_asset": {
                "asset_code": inc.affected_asset.asset_code,
                "name": inc.affected_asset.name,
                "hostname": inc.affected_asset.hostname,
                "criticality": inc.affected_asset.criticality,
            }
            if inc.affected_asset
            else None,
            "assigned_to": inc.assigned_to.username if inc.assigned_to else None,
            "created_at": inc.created_at.isoformat(),
            "resolved_at": inc.resolved_at.isoformat() if inc.resolved_at else None,
        },
        "findings": [
            {
                "id": f.id,
                "evidence_id": f.evidence_id,
                "agent_name": f.agent_name,
                "finding_type": f.finding_type,
                "severity": f.severity,
                "confidence": f.confidence,
                "confidence_category": f.confidence_category,
                "verification_status": f.verification_status,
                "source_attribution": f.source_attribution,
                "title": f.title,
                "summary": f.summary,
                "evidence": f.evidence_json,
                "created_at": f.created_at.isoformat(),
            }
            for f in findings
        ],
        "agent_executions": [
            {
                "execution_code": e.execution_code,
                "agent_name": e.agent_name,
                "agent_role": e.agent_role,
                "status": e.status,
                "duration_ms": e.duration_ms,
                "assigned_task": e.assigned_task,
                "started_at": e.started_at.isoformat(),
            }
            for e in executions
        ],
        "timeline": [
            {
                "id": l.id,
                "entry_type": l.entry_type,
                "agent_name": l.agent_name,
                "title": l.title,
                "details": l.details,
                "evidence": l.evidence_json,
                "event_timestamp": l.event_timestamp.isoformat(),
            }
            for l in logs
        ],
        "response_actions": [
            {
                "id": a.id,
                "action_code": a.action_code,
                "action_type": a.action_type,
                "target_resource": a.target_resource,
                "title": a.title,
                "description": a.description,
                "recommendation_reason": a.recommendation_reason,
                "risk_impact": a.risk_impact,
                "status": a.status,
                "review_notes": a.review_notes,
                "reviewed_at": a.reviewed_at.isoformat() if a.reviewed_at else None,
            }
            for a in actions
        ],
        "indicators": [
            {
                "id": i.id,
                "indicator_value": i.indicator_value,
                "indicator_type": i.indicator_type,
                "classification": i.classification,
                "severity": i.severity,
                "source_type": i.source_type,
                "is_blocked": i.is_blocked,
            }
            for i in indicators
        ],
    }


@router.patch("/api/incidents/{incident_id}/status")
async def update_incident_status(
    incident_id: str,
    req: UpdateIncidentStatusRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    inc = (
        db.query(Incident).filter(Incident.id == int(incident_id)).first()
        if incident_id.isdigit()
        else db.query(Incident).filter(Incident.incident_code == incident_id.upper()).first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    inc.status = req.status
    if req.severity:
        inc.severity = req.severity
    if req.status == "resolved":
        inc.resolved_at = datetime.now(timezone.utc)
    elif req.status == "reopened":
        inc.resolved_at = None

    if req.assigned_username:
        assignee = db.query(User).filter(User.username == req.assigned_username).first()
        if assignee:
            inc.assigned_to_id = assignee.id

    db.commit()
    record_audit_log(
        db,
        category="investigation",
        action=f"incident_status_{req.status}",
        resource_type="incident",
        resource_id=inc.incident_code,
        user=current_user,
        details={"status": inc.status, "severity": inc.severity},
    )
    await ws_manager.broadcast(
        "incident_updated",
        {"incident_code": inc.incident_code, "status": inc.status, "severity": inc.severity},
    )
    return {"incident_code": inc.incident_code, "status": inc.status, "severity": inc.severity}


@router.get("/api/investigations")
def list_investigations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    incs = db.query(Incident).order_by(Incident.updated_at.desc()).all()
    out = []
    for inc in incs:
        log_count = db.query(InvestigationLog).filter(InvestigationLog.incident_id == inc.id).count()
        finding_count = db.query(AgentFinding).filter(AgentFinding.incident_id == inc.id).count()
        out.append(
            {
                "id": inc.id,
                "incident_code": inc.incident_code,
                "title": inc.title,
                "category": inc.category,
                "severity": inc.severity,
                "status": inc.status,
                "risk_score": inc.risk_score,
                "timeline_entries": log_count,
                "agent_findings": finding_count,
                "updated_at": inc.updated_at.isoformat(),
            }
        )
    return {"investigations": out}


@router.post("/api/investigations/start")
async def start_investigation(
    req: StartInvestigationRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    incident = None
    if req.incident_code:
        incident = db.query(Incident).filter(Incident.incident_code == req.incident_code.upper()).first()

    payload = {
        "title": req.title or (incident.title if incident else "Manual Analyst Investigation"),
        "description": req.description or (incident.description if incident else ""),
    }
    res = run_multi_agent_workflow(
        db,
        trigger_type=req.category,
        payload=payload,
        incident=incident,
        create_incident_if_missing=(incident is None),
    )
    record_audit_log(
        db,
        category="investigation",
        action="investigation_workflow_started",
        resource_type="incident",
        resource_id=res["incident"]["incident_code"] if res.get("incident") else res["workflow_run_id"],
        user=current_user,
    )
    await ws_manager.broadcast("investigation_progress", res.get("incident") or {})
    return res


@router.post("/api/investigations/{incident_code}/notes")
def add_investigation_note(
    incident_code: str,
    req: AddInvestigationNoteRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    inc = db.query(Incident).filter(Incident.incident_code == incident_code.upper()).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    log = InvestigationLog(
        incident_id=inc.id,
        author_id=current_user.id,
        entry_type="analyst_note",
        title=req.title,
        details=req.details,
        event_timestamp=datetime.now(timezone.utc),
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    record_audit_log(
        db,
        category="investigation",
        action="added_analyst_note",
        resource_type="incident",
        resource_id=inc.incident_code,
        user=current_user,
        details={"title": req.title},
    )
    return {"id": log.id, "title": log.title, "event_timestamp": log.event_timestamp.isoformat()}
