from datetime import datetime, timezone
from typing import Any, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.database.session import get_db
from app.models import Incident, ThreatIndicator, User
from app.security.auth import get_current_user, record_audit_log, require_roles

router = APIRouter(prefix="/api/intelligence", tags=["Threat Intelligence"])


class CreateIndicatorRequest(BaseModel):
    indicator_value: str = Field(min_length=2, max_length=255)
    indicator_type: str = Field(pattern="^(ip|domain|url|sha256|email)$")
    classification: str = Field(min_length=2, max_length=64)
    threat_family: str = Field(default="Analyst-Submitted", max_length=80)
    severity: str = Field(default="medium", pattern="^(critical|high|medium|low)$")
    confidence: float = Field(ge=0.0, le=1.0, default=0.8)
    source_type: str = Field(
        default="simulated_intel",
        pattern="^(simulated_intel|internal_telemetry|verified_external)$",
    )
    source_name: str = Field(default="Analyst Enrichment", max_length=120)
    related_incident_code: Optional[str] = None
    metadata_json: dict[str, Any] = Field(default_factory=dict)


@router.get("/indicators")
def list_indicators(
    q: Optional[str] = None,
    indicator_type: Optional[str] = None,
    source_type: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(ThreatIndicator)
    if q:
        query = query.filter(ThreatIndicator.indicator_value.contains(q.strip()))
    if indicator_type:
        query = query.filter(ThreatIndicator.indicator_type == indicator_type)
    if source_type:
        query = query.filter(ThreatIndicator.source_type == source_type)

    rows = query.order_by(ThreatIndicator.last_seen_at.desc()).all()
    incidents_map = {inc.id: inc.incident_code for inc in db.query(Incident).all()}

    return {
        "indicators": [
            {
                "id": r.id,
                "indicator_value": r.indicator_value,
                "indicator_type": r.indicator_type,
                "classification": r.classification,
                "threat_family": r.threat_family,
                "severity": r.severity,
                "confidence": r.confidence,
                "source_type": r.source_type,
                "source_name": r.source_name,
                "related_incident_code": incidents_map.get(r.related_incident_id),
                "is_blocked": r.is_blocked,
                "metadata": r.metadata_json,
                "first_seen_at": r.first_seen_at.isoformat(),
                "last_seen_at": r.last_seen_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/indicators")
def create_indicator(
    req: CreateIndicatorRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    inc_id = None
    if req.related_incident_code:
        inc = db.query(Incident).filter(Incident.incident_code == req.related_incident_code.upper()).first()
        if inc:
            inc_id = inc.id

    ind = ThreatIndicator(
        indicator_value=req.indicator_value.strip(),
        indicator_type=req.indicator_type,
        classification=req.classification,
        threat_family=req.threat_family,
        severity=req.severity,
        confidence=req.confidence,
        source_type=req.source_type,
        source_name=req.source_name,
        related_incident_id=inc_id,
        metadata_json=req.metadata_json,
        first_seen_at=datetime.now(timezone.utc),
        last_seen_at=datetime.now(timezone.utc),
    )
    db.add(ind)
    db.commit()
    db.refresh(ind)

    record_audit_log(
        db,
        category="investigation",
        action="threat_indicator_added",
        resource_type="threat_indicator",
        resource_id=str(ind.id),
        user=current_user,
        details={"value": ind.indicator_value, "source_type": ind.source_type},
    )
    return {"id": ind.id, "indicator_value": ind.indicator_value, "status": "created"}


@router.post("/indicators/{indicator_id}/toggle-block")
def toggle_indicator_block(
    indicator_id: int,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    ind = db.query(ThreatIndicator).filter(ThreatIndicator.id == indicator_id).first()
    if not ind:
        raise HTTPException(status_code=404, detail="Indicator not found")
    ind.is_blocked = not ind.is_blocked
    db.commit()
    record_audit_log(
        db,
        category="response_approval",
        action="indicator_block_toggled",
        resource_type="threat_indicator",
        resource_id=ind.indicator_value,
        user=current_user,
        details={"is_blocked": ind.is_blocked},
    )
    return {"id": ind.id, "is_blocked": ind.is_blocked}
