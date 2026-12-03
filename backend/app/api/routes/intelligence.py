from datetime import datetime, timezone
from typing import Any, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.core.websocket import ws_manager
from app.database.session import get_db
from app.models import (
    Incident,
    IntelligenceSyncLog,
    ThreatIndicator,
    ThreatIntelligenceSource,
    User,
)
from app.security.auth import get_current_user, record_audit_log, require_roles
from app.services.threat_intel import threat_intel_hub

router = APIRouter(prefix="/api/intelligence", tags=["Threat Intelligence"])


class LookupIndicatorRequest(BaseModel):
    indicator_value: str = Field(min_length=2, max_length=255)
    indicator_type: str = Field(pattern="^(ip|domain|url|sha256)$")
    query_external: bool = True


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
async def create_indicator(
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
    await ws_manager.broadcast(
        "indicator_updated",
        {"id": ind.id, "indicator_value": ind.indicator_value, "action": "created"},
    )
    return {"id": ind.id, "indicator_value": ind.indicator_value, "status": "created"}


@router.post("/indicators/{indicator_id}/toggle-block")
async def toggle_indicator_block(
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
    await ws_manager.broadcast(
        "indicator_updated",
        {"id": ind.id, "indicator_value": ind.indicator_value, "is_blocked": ind.is_blocked},
    )
    return {"id": ind.id, "is_blocked": ind.is_blocked}


@router.get("/providers")
def list_threat_intel_providers(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sources = db.query(ThreatIntelligenceSource).order_by(ThreatIntelligenceSource.id.asc()).all()
    logs = (
        db.query(IntelligenceSyncLog)
        .order_by(IntelligenceSyncLog.synced_at.desc())
        .limit(30)
        .all()
    )
    src_by_id = {s.id: s.provider_key for s in sources}
    return {
        "providers": [
            {
                "id": s.id,
                "provider_key": s.provider_key,
                "display_name": s.display_name,
                "provider_type": s.provider_type,
                "is_enabled": s.is_enabled,
                "is_configured": s.is_configured,
                "health_status": s.health_status,
                "last_sync_at": s.last_sync_at.isoformat() if s.last_sync_at else None,
                "last_error": s.last_error,
                "requests_today": s.requests_today,
                "rate_limit_note": s.rate_limit_note,
                "config": s.config_json,
            }
            for s in sources
        ],
        "sync_logs": [
            {
                "id": lg.id,
                "provider_key": src_by_id.get(lg.source_id, "unknown"),
                "sync_type": lg.sync_type,
                "status": lg.status,
                "records_fetched": lg.records_fetched,
                "records_upserted": lg.records_upserted,
                "duration_ms": lg.duration_ms,
                "error_message": lg.error_message,
                "synced_at": lg.synced_at.isoformat(),
            }
            for lg in logs
        ],
    }


@router.post("/providers/{provider_key}/toggle")
def toggle_provider_enabled(
    provider_key: str,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    src = (
        db.query(ThreatIntelligenceSource)
        .filter(ThreatIntelligenceSource.provider_key == provider_key)
        .first()
    )
    if not src:
        raise HTTPException(status_code=404, detail="Provider not found")
    src.is_enabled = not src.is_enabled
    db.commit()
    record_audit_log(
        db,
        category="config",
        action="ti_provider_toggled",
        resource_type="threat_intelligence_source",
        resource_id=provider_key,
        user=current_user,
        details={"is_enabled": src.is_enabled},
    )
    return {"provider_key": src.provider_key, "is_enabled": src.is_enabled}


@router.post("/providers/{provider_key}/sync")
def sync_provider(
    provider_key: str,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    res = threat_intel_hub.sync_provider_feed(db, provider_key)
    if res.get("status") == "not_found":
        raise HTTPException(status_code=404, detail="Provider not found")
    record_audit_log(
        db,
        category="investigation",
        action="ti_provider_synced",
        resource_type="threat_intelligence_source",
        resource_id=provider_key,
        user=current_user,
        details=res,
    )
    return res


@router.post("/lookup")
def lookup_indicator_multi_provider(
    req: LookupIndicatorRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    res = threat_intel_hub.lookup_indicator(
        db,
        ioc_type=req.indicator_type,
        value=req.indicator_value,
        query_external=req.query_external,
    )
    record_audit_log(
        db,
        category="investigation",
        action="ti_indicator_lookup",
        resource_type="threat_indicator",
        resource_id=req.indicator_value[:64],
        user=current_user,
        details={"verdict": res["verdict"], "confidence_category": res["confidence_category"]},
    )
    return res
