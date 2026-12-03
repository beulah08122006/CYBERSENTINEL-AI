from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session, joinedload
from app.core.websocket import ws_manager
from app.database.session import get_db
from app.models import NetworkConnection, NetworkNode, SecurityEvent, User
from app.security.auth import get_current_user, record_audit_log, require_roles

router = APIRouter(tags=["Network & Alerts"])


class AlertStatusUpdate(BaseModel):
    status: str = Field(pattern="^(new|investigating|escalated|resolved)$")


@router.get("/api/network/topology")
def get_network_topology(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    nodes = db.query(NetworkNode).all()
    conns = db.query(NetworkConnection).all()
    return {
        "nodes": [
            {
                "id": str(n.id),
                "node_code": n.node_code,
                "label": n.label,
                "node_type": n.node_type,
                "ip_address": n.ip_address,
                "risk_level": n.risk_level,
                "position": {"x": n.pos_x, "y": n.pos_y},
                "metadata": n.metadata_json,
            }
            for n in nodes
        ],
        "edges": [
            {
                "id": f"e-{c.id}",
                "source": str(c.source_node_id),
                "target": str(c.target_node_id),
                "protocol": c.protocol,
                "port": c.port,
                "traffic_status": c.traffic_status,
                "bandwidth_kbps": c.bandwidth_kbps,
                "metadata": c.metadata_json,
            }
            for c in conns
        ],
    }


@router.get("/api/network/events")
def get_network_events(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    events = (
        db.query(SecurityEvent)
        .order_by(SecurityEvent.detected_at.desc())
        .limit(40)
        .all()
    )
    return {
        "events": [
            {
                "id": e.id,
                "event_code": e.event_code,
                "event_type": e.event_type,
                "source_ip": e.source_ip,
                "destination_ip": e.destination_ip,
                "severity": e.severity,
                "title": e.title,
                "status": e.status,
                "detected_at": e.detected_at.isoformat(),
            }
            for e in events
        ]
    }


@router.get("/api/alerts")
def list_alerts(
    severity: Optional[str] = None,
    category: Optional[str] = None,
    status: Optional[str] = None,
    q: Optional[str] = None,
    date_from: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(SecurityEvent).options(joinedload(SecurityEvent.asset))
    if severity:
        query = query.filter(SecurityEvent.severity == severity)
    if category:
        query = query.filter(SecurityEvent.event_type == category)
    if status:
        query = query.filter(SecurityEvent.status == status)
    if q:
        term = q.strip()
        query = query.filter(
            (SecurityEvent.title.contains(term))
            | (SecurityEvent.event_code.contains(term))
            | (SecurityEvent.source_ip.contains(term))
            | (SecurityEvent.user_identifier.contains(term))
        )
    if date_from:
        query = query.filter(SecurityEvent.detected_at >= date_from)

    rows = query.order_by(SecurityEvent.detected_at.desc()).all()
    return {
        "alerts": [
            {
                "id": r.id,
                "event_code": r.event_code,
                "category": r.event_type,
                "source_origin": r.source_origin,
                "severity": r.severity,
                "status": r.status,
                "title": r.title,
                "source_ip": r.source_ip,
                "destination_ip": r.destination_ip,
                "user_identifier": r.user_identifier,
                "asset_code": r.asset.asset_code if r.asset else None,
                "raw_payload": r.raw_payload_json,
                "ml_prediction": r.ml_prediction_json,
                "detected_at": r.detected_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.patch("/api/alerts/{alert_id}/status")
async def update_alert_status(
    alert_id: int,
    req: AlertStatusUpdate,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    ev = db.query(SecurityEvent).filter(SecurityEvent.id == alert_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Alert not found")
    ev.status = req.status
    db.commit()
    record_audit_log(
        db,
        category="investigation",
        action="alert_status_updated",
        resource_type="security_event",
        resource_id=ev.event_code,
        user=current_user,
        details={"status": req.status},
    )
    await ws_manager.broadcast(
        "alert_updated",
        {"id": ev.id, "event_code": ev.event_code, "status": ev.status},
    )
    return {"id": ev.id, "event_code": ev.event_code, "status": ev.status}
