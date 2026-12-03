from typing import Any, Optional
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.core.websocket import ws_manager
from app.database.session import get_db
from app.models import AgentExecution, AgentFinding, AgentTask, Incident, User
from app.security.auth import get_current_user, require_roles
from app.workflows.orchestrator import run_multi_agent_workflow

router = APIRouter(prefix="/api/agents", tags=["AI Agents"])

AGENT_CATALOG = [
    {
        "agent_name": "central_orchestrator",
        "agent_role": "Central Orchestrator",
        "description": "Coordinates LangGraph StateGraph routing, parallel fan-out, retries, and consolidation.",
        "upstream": [],
        "downstream": ["detection_agent"],
    },
    {
        "agent_name": "detection_agent",
        "agent_role": "Detection Agent",
        "description": "Classifies incoming security events and extracts IP, domain, URL, and hash indicators.",
        "upstream": ["central_orchestrator"],
        "downstream": ["phishing_agent", "threat_intel_agent"],
    },
    {
        "agent_name": "phishing_agent",
        "agent_role": "Phishing Analysis Agent",
        "description": "Inspects email headers, Reply-To mismatches, URLs, and Random Forest probabilities.",
        "upstream": ["detection_agent"],
        "downstream": ["investigation_agent"],
    },
    {
        "agent_name": "threat_intel_agent",
        "agent_role": "Threat Intelligence Agent",
        "description": "Correlates observables against IOC records and distinguishes simulated vs internal intel.",
        "upstream": ["detection_agent"],
        "downstream": ["investigation_agent"],
    },
    {
        "agent_name": "investigation_agent",
        "agent_role": "Investigation Agent",
        "description": "Correlates historical security events and reconstructs chronological attack sequences.",
        "upstream": ["phishing_agent", "threat_intel_agent"],
        "downstream": ["risk_assessment_agent"],
    },
    {
        "agent_name": "risk_assessment_agent",
        "agent_role": "Risk Assessment Agent",
        "description": "Calculates composite risk score, severity rating, confidence, and scoring factors.",
        "upstream": ["investigation_agent"],
        "downstream": ["response_agent"],
    },
    {
        "agent_name": "response_agent",
        "agent_role": "Response Agent",
        "description": "Prepares containment plans and queues sensitive actions for mandatory human approval.",
        "upstream": ["risk_assessment_agent"],
        "downstream": ["central_orchestrator"],
    },
]


class ExecuteAgentRequest(BaseModel):
    trigger_type: str = Field(default="phishing", pattern="^(phishing|intrusion|malware|general)$")
    incident_code: Optional[str] = None
    payload: dict[str, Any] = Field(default_factory=dict)


@router.get("")
def list_agents(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    executions = (
        db.query(AgentExecution)
        .order_by(AgentExecution.started_at.desc())
        .limit(100)
        .all()
    )
    findings = (
        db.query(AgentFinding)
        .order_by(AgentFinding.created_at.desc())
        .limit(50)
        .all()
    )

    agents_out = []
    for spec in AGENT_CATALOG:
        name = spec["agent_name"]
        agent_execs = [e for e in executions if e.agent_name == name]
        latest = agent_execs[0] if agent_execs else None
        agent_findings = [f for f in findings if f.agent_name == name][:4]
        errors = [e.error_message for e in agent_execs if e.error_message]
        agents_out.append(
            {
                **spec,
                "status": latest.status if latest else "idle",
                "assigned_task": latest.assigned_task if latest else "Standby awaiting orchestrator dispatch",
                "progress_pct": latest.progress_pct if latest else 0,
                "duration_ms": latest.duration_ms if latest else 0,
                "last_activity": latest.started_at.isoformat() if latest else None,
                "total_runs": len(agent_execs),
                "errors": errors[:3],
                "findings": [
                    {
                        "id": f.id,
                        "evidence_id": f.evidence_id,
                        "title": f.title,
                        "severity": f.severity,
                        "confidence": f.confidence,
                        "confidence_category": f.confidence_category,
                        "verification_status": f.verification_status,
                        "source_attribution": f.source_attribution,
                        "summary": f.summary,
                        "created_at": f.created_at.isoformat(),
                    }
                    for f in agent_findings
                ],
                "execution_history": [
                    {
                        "execution_code": e.execution_code,
                        "workflow_run_id": e.workflow_run_id,
                        "status": e.status,
                        "assigned_task": e.assigned_task,
                        "duration_ms": e.duration_ms,
                        "started_at": e.started_at.isoformat(),
                    }
                    for e in agent_execs[:6]
                ],
            }
        )

    return {"agents": agents_out}


@router.get("/activity")
def get_agent_activity(
    limit: int = 40,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(AgentExecution)
        .order_by(AgentExecution.started_at.desc())
        .limit(min(limit, 100))
        .all()
    )
    tasks = (
        db.query(AgentTask)
        .order_by(AgentTask.created_at.desc())
        .limit(40)
        .all()
    )
    return {
        "executions": [
            {
                "id": r.id,
                "execution_code": r.execution_code,
                "workflow_run_id": r.workflow_run_id,
                "agent_name": r.agent_name,
                "agent_role": r.agent_role,
                "incident_id": r.incident_id,
                "status": r.status,
                "assigned_task": r.assigned_task,
                "progress_pct": r.progress_pct,
                "duration_ms": r.duration_ms,
                "error_message": r.error_message,
                "started_at": r.started_at.isoformat(),
            }
            for r in rows
        ],
        "planned_tasks": [
            {
                "task_code": t.task_code,
                "workflow_run_id": t.workflow_run_id,
                "agent_name": t.agent_name,
                "task_type": t.task_type,
                "priority": t.priority,
                "status": t.status,
                "depends_on": t.depends_on_json,
                "created_at": t.created_at.isoformat(),
            }
            for t in tasks
        ],
    }


@router.post("/execute")
async def execute_agent_workflow(
    req: ExecuteAgentRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    incident = None
    if req.incident_code:
        incident = db.query(Incident).filter(Incident.incident_code == req.incident_code.upper()).first()

    payload = dict(req.payload or {})
    if not payload and incident:
        payload = {"title": incident.title, "description": incident.description}

    result = run_multi_agent_workflow(
        db,
        trigger_type=req.trigger_type,
        payload=payload,
        incident=incident,
        create_incident_if_missing=(incident is None),
        actor_user_id=current_user.id,
    )
    await ws_manager.broadcast(
        "agent_workflow_completed",
        {
            "workflow_run_id": result["workflow_run_id"],
            "incident": result.get("incident"),
            "agents_executed": len(result.get("agent_traces", [])),
        },
    )
    return result
