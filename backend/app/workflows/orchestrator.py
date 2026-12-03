from datetime import datetime, timedelta, timezone
import uuid
from typing import Any, Optional
from langgraph.graph import END, START, StateGraph
from sqlalchemy.orm import Session
from app.agents.schemas import CyberSentinelState
from app.agents.specialists import (
    central_orchestrator_entry,
    central_orchestrator_finalize,
    detection_agent_node,
    make_investigation_node,
    make_risk_assessment_node,
    make_threat_intel_node,
    phishing_agent_node,
    response_agent_node,
    self_verification_node,
)
from app.core.config import get_settings
from app.models import (
    AgentExecution,
    AgentFinding,
    AgentTask,
    AuditLog,
    Incident,
    InvestigationLog,
    InvestigationMemory,
    Notification,
    ResponseAction,
    ThreatIndicator,
)

settings = get_settings()


def _route_after_detection(state: CyberSentinelState) -> list[str]:
    targets = state.get("route_targets") or ["threat_intel_agent"]
    return targets


def _route_after_verification(state: CyberSentinelState) -> str:
    ver = state.get("verification_output") or {}
    if ver.get("needs_followup") and not state.get("followup_done", False):
        return "threat_intel_agent"
    return "risk_assessment_agent"


def _route_after_risk(state: CyberSentinelState) -> str:
    risk = state.get("risk_output") or {}
    if risk.get("severity") == "low" and risk.get("confidence_category") == "insufficient_evidence":
        return "central_orchestrator_finalize"
    return "response_agent"


def build_cybersentinel_graph(db: Session):
    """Compile the LangGraph StateGraph coordinating all 7 specialized SOC agents with planning & self-verification."""
    graph = StateGraph(CyberSentinelState)

    graph.add_node("central_orchestrator_entry", central_orchestrator_entry)
    graph.add_node("detection_agent", detection_agent_node)
    graph.add_node("phishing_agent", phishing_agent_node)
    graph.add_node("threat_intel_agent", make_threat_intel_node(db))
    graph.add_node("investigation_agent", make_investigation_node(db))
    graph.add_node("self_verification", self_verification_node)
    graph.add_node("risk_assessment_agent", make_risk_assessment_node(db))
    graph.add_node("response_agent", response_agent_node)
    graph.add_node("central_orchestrator_finalize", central_orchestrator_finalize)

    graph.add_edge(START, "central_orchestrator_entry")
    graph.add_edge("central_orchestrator_entry", "detection_agent")

    graph.add_conditional_edges(
        "detection_agent",
        _route_after_detection,
        {
            "phishing_agent": "phishing_agent",
            "threat_intel_agent": "threat_intel_agent",
        },
    )

    graph.add_edge("phishing_agent", "investigation_agent")
    graph.add_edge("threat_intel_agent", "investigation_agent")
    graph.add_edge("investigation_agent", "self_verification")

    graph.add_conditional_edges(
        "self_verification",
        _route_after_verification,
        {
            "threat_intel_agent": "threat_intel_agent",
            "risk_assessment_agent": "risk_assessment_agent",
        },
    )

    graph.add_conditional_edges(
        "risk_assessment_agent",
        _route_after_risk,
        {
            "response_agent": "response_agent",
            "central_orchestrator_finalize": "central_orchestrator_finalize",
        },
    )

    graph.add_edge("response_agent", "central_orchestrator_finalize")
    graph.add_edge("central_orchestrator_finalize", END)

    return graph.compile()


def run_multi_agent_workflow(
    db: Session,
    *,
    trigger_type: str,
    payload: dict[str, Any],
    ml_result: Optional[dict[str, Any]] = None,
    security_event_id: Optional[int] = None,
    incident: Optional[Incident] = None,
    asset_id: Optional[int] = None,
    create_incident_if_missing: bool = True,
    actor_user_id: Optional[int] = None,
) -> dict[str, Any]:
    """Execute the 7-agent LangGraph workflow and persist plans, tasks, traces, findings, memory, and human-gated actions."""
    workflow_run_id = f"WF-{uuid.uuid4().hex[:10].upper()}"
    compiled = build_cybersentinel_graph(db)

    initial_state: CyberSentinelState = {
        "workflow_run_id": workflow_run_id,
        "trigger_type": trigger_type,
        "payload": payload,
        "actor_user_id": actor_user_id,
        "incident_id": incident.id if incident else None,
        "incident_code": incident.incident_code if incident else None,
        "security_event_id": security_event_id,
        "asset_id": asset_id,
        "ml_result": ml_result or {},
        "agent_traces": [],
        "findings_buffer": [],
        "evidence_items": [],
        "errors": [],
        "retry_counts": {},
    }

    final_state = compiled.invoke(initial_state)
    risk = final_state.get("risk_output") or {}
    inv = final_state.get("investigation_output") or {}
    ti = final_state.get("threat_intel_output") or {}
    resp = final_state.get("response_output") or {}
    plan = final_state.get("investigation_plan") or {}
    ver = final_state.get("verification_output") or {}
    traces = final_state.get("agent_traces") or []
    findings_buf = final_state.get("findings_buffer") or []
    mitre_list = final_state.get("mitre_techniques") or inv.get("mitre_techniques", [])

    now = datetime.now(timezone.utc)

    # Create or update Incident
    if incident is None and create_incident_if_missing:
        next_num = db.query(Incident).count() + 1
        inc_code = f"INC-{next_num:03d}"
        while db.query(Incident).filter(Incident.incident_code == inc_code).first():
            next_num += 1
            inc_code = f"INC-{next_num:03d}"

        title = payload.get("subject") or payload.get("title") or f"Automated {trigger_type.title()} Threat Investigation"
        incident = Incident(
            incident_code=inc_code,
            title=str(title)[:240],
            description=inv.get("summary") or risk.get("summary") or f"Multi-agent {trigger_type} investigation.",
            category=trigger_type,
            severity=risk.get("severity", "medium"),
            status="investigating",
            risk_score=float(risk.get("risk_score", 50.0)),
            confidence_score=float(risk.get("confidence", 0.65)),
            source_event_id=security_event_id,
            affected_asset_id=asset_id,
            ml_summary_json=ml_result or {},
            attack_sequence_json=inv.get("attack_sequence", []),
            mitre_techniques_json=mitre_list,
            risk_breakdown_json=risk.get("risk_breakdown", {}),
        )
        db.add(incident)
        db.flush()
    elif incident is not None:
        incident.risk_score = float(risk.get("risk_score", incident.risk_score))
        incident.severity = risk.get("severity", incident.severity)
        incident.confidence_score = float(risk.get("confidence", incident.confidence_score))
        if inv.get("attack_sequence"):
            incident.attack_sequence_json = inv["attack_sequence"]
        if mitre_list:
            incident.mitre_techniques_json = mitre_list
        if risk.get("risk_breakdown"):
            incident.risk_breakdown_json = risk["risk_breakdown"]
        db.flush()

    # Persist Agent Executions & Agent Findings
    exec_by_agent: dict[str, AgentExecution] = {}
    for idx, tr in enumerate(traces, start=1):
        ex = AgentExecution(
            execution_code=f"EXE-{workflow_run_id[-6:]}-{idx:02d}-{uuid.uuid4().hex[:4].upper()}",
            workflow_run_id=workflow_run_id,
            agent_name=tr["agent_name"],
            agent_role=tr["agent_role"],
            incident_id=incident.id if incident else None,
            security_event_id=security_event_id,
            status=tr.get("status", "completed"),
            assigned_task=tr.get("assigned_task", "")[:250],
            progress_pct=100 if tr.get("status") == "completed" else 0,
            duration_ms=int(tr.get("duration_ms", 25)),
            input_summary_json={"trigger_type": trigger_type, "workflow_run_id": workflow_run_id},
            output_summary_json=tr.get("output", {"summary": tr.get("summary", "")}),
            error_message=tr.get("error"),
            started_at=now,
            completed_at=now,
        )
        db.add(ex)
        db.flush()
        exec_by_agent[tr["agent_name"]] = ex

    # Persist planned AgentTask rows showing autonomous planning & execution status
    for pstep in plan.get("planned_steps", []):
        ag_name = pstep["agent"]
        ex = exec_by_agent.get(ag_name)
        t_status = ex.status if ex else ("skipped" if ag_name == "response_agent" and not resp.get("recommended_actions") else "completed")
        db.add(
            AgentTask(
                task_code=f"TSK-{workflow_run_id[-6:]}-{pstep['step']:02d}-{uuid.uuid4().hex[:4].upper()}",
                workflow_run_id=workflow_run_id,
                execution_id=ex.id if ex else None,
                incident_id=incident.id if incident else None,
                agent_name=ag_name,
                task_type=pstep["task"][:60],
                priority=1 if plan.get("priority") == "high" else 2,
                status=t_status,
                depends_on_json=pstep.get("depends_on", []),
                input_payload_json={"trigger_type": trigger_type},
                output_summary_json=ex.output_summary_json if ex else None,
                started_at=now,
                completed_at=now,
            )
        )

    for f in findings_buf:
        ex = exec_by_agent.get(f["agent_name"])
        if ex:
            db.add(
                AgentFinding(
                    execution_id=ex.id,
                    incident_id=incident.id if incident else None,
                    agent_name=f["agent_name"],
                    finding_type=f["finding_type"],
                    severity=f["severity"],
                    confidence=float(f.get("confidence", 0.7)),
                    confidence_category=f.get("confidence_category", "medium"),
                    evidence_id=f.get("evidence_id"),
                    verification_status=f.get("verification_status", "verified"),
                    source_attribution=f.get("source_attribution", f["agent_name"]),
                    title=f["title"][:250],
                    summary=f["summary"],
                    evidence_json=f.get("evidence_json", {}),
                )
            )

    # Persist newly cataloged IOCs
    for ioc in ti.get("new_indicators", []):
        exists = db.query(ThreatIndicator).filter(ThreatIndicator.indicator_value == ioc["indicator"]).first()
        if not exists:
            db.add(
                ThreatIndicator(
                    indicator_value=ioc["indicator"][:250],
                    indicator_type=ioc["type"],
                    classification=ioc["classification"],
                    threat_family="Detected-Observable",
                    severity=ioc["severity"],
                    confidence=float(ioc["confidence"]),
                    source_type=ioc["source_type"],
                    source_name=ioc["source_name"],
                    related_incident_id=incident.id if incident else None,
                    metadata_json={"workflow_run_id": workflow_run_id},
                )
            )

    # Persist Investigation Timeline Logs & Scoped Investigation Memory
    if incident:
        for item in inv.get("timeline", []):
            db.add(
                InvestigationLog(
                    incident_id=incident.id,
                    agent_name="investigation_agent",
                    entry_type="timeline_event",
                    title=item.get("stage", "Investigation Step"),
                    details=item.get("detail", ""),
                    evidence_json={"workflow_run_id": workflow_run_id},
                    event_timestamp=now,
                )
            )

        if actor_user_id is not None:
            det = final_state.get("detection_output") or {}
            primary_ioc = (det.get("extracted_ips") or det.get("extracted_domains") or det.get("extracted_hashes") or [None])[0]
            db.add(
                InvestigationMemory(
                    user_id=actor_user_id,
                    scope="shared_soc" if risk.get("severity") in {"critical", "high"} else "private",
                    incident_id=incident.id,
                    indicator_value=primary_ioc,
                    summary=risk.get("summary") or inv.get("summary") or incident.title,
                    evidence_refs_json=final_state.get("evidence_items", [])[:8],
                    expires_at=now + timedelta(days=int(settings.INVESTIGATION_MEMORY_RETENTION_DAYS)),
                )
            )

    # Persist Response Actions (always pending_approval!)
    created_actions: list[dict[str, Any]] = []
    if incident and resp.get("recommended_actions"):
        existing_act_count = db.query(ResponseAction).count()
        for offset, act in enumerate(resp.get("recommended_actions", []), start=1):
            code = f"ACT-{existing_act_count + offset:03d}"
            while db.query(ResponseAction).filter(ResponseAction.action_code == code).first():
                existing_act_count += 1
                code = f"ACT-{existing_act_count + offset:03d}"
            ra = ResponseAction(
                action_code=code,
                incident_id=incident.id,
                action_type=act["action_type"],
                target_resource=act["target_resource"][:190],
                title=act["title"][:250],
                description=act["description"],
                recommendation_reason=act["recommendation_reason"],
                risk_impact=act.get("risk_impact", "medium"),
                status="pending_approval",
                requested_by_agent="response_agent",
            )
            db.add(ra)
            db.flush()
            created_actions.append(
                {
                    "id": ra.id,
                    "action_code": ra.action_code,
                    "title": ra.title,
                    "status": ra.status,
                    "risk_impact": ra.risk_impact,
                }
            )

        if risk.get("severity") in {"critical", "high"}:
            db.add(
                Notification(
                    incident_id=incident.id,
                    severity=risk.get("severity", "high"),
                    title=f"{incident.incident_code}: {risk.get('severity', 'high').upper()} Risk Incident Created",
                    message=risk.get("summary", "Human review recommended for queued response actions."),
                )
            )

    db.add(
        AuditLog(
            actor_username="central_orchestrator",
            actor_role="agent",
            category="agent",
            action="multi_agent_workflow_completed",
            resource_type="incident",
            resource_id=incident.incident_code if incident else workflow_run_id,
            status="success",
            details_json={
                "workflow_run_id": workflow_run_id,
                "trigger_type": trigger_type,
                "selected_agents": plan.get("selected_agents", []),
                "agents_executed": len(traces),
                "actions_queued": len(created_actions),
                "confidence_category": risk.get("confidence_category", "medium"),
            },
        )
    )
    db.commit()

    return {
        "workflow_run_id": workflow_run_id,
        "investigation_plan": plan,
        "verification_output": ver,
        "incident": {
            "id": incident.id,
            "incident_code": incident.incident_code,
            "title": incident.title,
            "severity": incident.severity,
            "status": incident.status,
            "risk_score": incident.risk_score,
            "confidence_score": incident.confidence_score,
            "confidence_category": risk.get("confidence_category", "medium"),
            "mitre_techniques": mitre_list,
        }
        if incident
        else None,
        "detection_output": final_state.get("detection_output"),
        "phishing_output": final_state.get("phishing_output"),
        "threat_intel_output": final_state.get("threat_intel_output"),
        "investigation_output": final_state.get("investigation_output"),
        "risk_output": final_state.get("risk_output"),
        "response_output": final_state.get("response_output"),
        "evidence_items": final_state.get("evidence_items", []),
        "recommended_actions": created_actions,
        "agent_traces": traces,
        "errors": final_state.get("errors", []),
    }
