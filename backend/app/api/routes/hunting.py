from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.chatbot import tools as cb_tools
from app.database.session import get_db
from app.models import Incident, User
from app.security.auth import get_current_user
from app.services.operations_service import (
    build_ioc_relationship_graph,
    compute_predictive_analytics,
    execute_threat_hunt,
    prioritize_asset_vulnerabilities,
    reconstruct_attack_chain,
)

router = APIRouter(tags=["Advanced Security Operations"])


class ThreatHuntRequest(BaseModel):
    indicator: Optional[str] = None
    asset_query: Optional[str] = None
    severity: Optional[str] = Field(default=None, pattern="^(critical|high|medium|low)$")
    category: Optional[str] = None
    source_origin: Optional[str] = Field(default=None, pattern="^(real|imported|test|demo)$")
    hours_back: int = Field(default=168, ge=1, le=2160)


class CopilotRequest(BaseModel):
    action: str = Field(pattern="^(summarize_incident|investigation_steps|defensive_recommendations|explain_risk)$")
    incident_code: str


@router.post("/api/hunting/query")
def run_threat_hunting_query(
    req: ThreatHuntRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return execute_threat_hunt(
        db,
        indicator=req.indicator,
        asset_query=req.asset_query,
        severity=req.severity,
        category=req.category,
        source_origin=req.source_origin,
        hours_back=req.hours_back,
    )


@router.get("/api/intelligence/graph")
def get_unified_ioc_graph(
    incident_code: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return build_ioc_relationship_graph(db, incident_code=incident_code)


@router.get("/api/incidents/{incident_code}/attack-chain")
def get_incident_attack_chain(
    incident_code: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    res = reconstruct_attack_chain(db, incident_code)
    if not res:
        raise HTTPException(status_code=404, detail="Incident not found")
    return res


@router.get("/api/risk/explain/{incident_code}")
def explain_incident_risk(
    incident_code: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inc = db.query(Incident).filter(Incident.incident_code == incident_code.upper()).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {
        "incident_code": inc.incident_code,
        "risk_score": inc.risk_score,
        "severity": inc.severity,
        "confidence_score": inc.confidence_score,
        "risk_breakdown": inc.risk_breakdown_json
        or {
            "total_score": inc.risk_score,
            "methodology": "Composite weighted risk score (ML 60% + ThreatIntel 22% + Asset/Exposure 16% + Correlation 8%).",
        },
    }


@router.get("/api/analytics/predictive")
def get_predictive_analytics(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return compute_predictive_analytics(db)


@router.get("/api/vulnerabilities/prioritize")
def get_prioritized_vulnerabilities(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return prioritize_asset_vulnerabilities(db)


@router.post("/api/copilot/action")
def run_analyst_copilot_action(
    req: CopilotRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    det = cb_tools.get_incident_details(db, req.incident_code)
    if not det:
        raise HTTPException(status_code=404, detail="Incident not found")
    inc = det["incident"]

    if req.action == "summarize_incident":
        text = (
            f"{inc['incident_code']} ({inc['severity'].upper()} / Risk {inc['risk_score']}/100): {inc['title']}. "
            f"Observed {len(det['findings'])} agent findings and {len(det['indicators'])} indicators."
        )
    elif req.action == "investigation_steps":
        steps = [f"1. Verify source event {(det.get('source_event') or {}).get('event_code', 'telemetry')}"]
        if det["indicators"]:
            steps.append(f"2. Cross-check IOCs ({', '.join(i['value'] for i in det['indicators'][:3])}) across external TI feeds")
        if det.get("affected_asset"):
            steps.append(f"3. Inspect asset {det['affected_asset']['asset_code']} ({det['affected_asset']['hostname']}) logs")
        steps.append("4. Review pending human-gated response actions before containment")
        text = "\n".join(steps)
    elif req.action == "defensive_recommendations":
        acts = det.get("response_actions", [])
        text = "\n".join(f"- {a['action_code']} [{a['status']}]: {a['title']}" for a in acts) or "No actions queued yet."
    else:
        rb = inc.get("risk_breakdown") or {}
        text = f"Risk {inc['risk_score']}/100 ({inc['severity'].upper()}). Breakdown: {rb or 'Weighted composite score'}"

    return {"incident_code": inc["incident_code"], "action": req.action, "output": text, "details": det}
