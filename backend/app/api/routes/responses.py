from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session, joinedload
from app.core.websocket import ws_manager
from app.database.session import get_db
from app.models import Incident, InvestigationLog, ResponseAction, ResponseApproval, User
from app.security.auth import get_current_user, record_audit_log, require_roles

router = APIRouter(prefix="/api/responses", tags=["Incident Response"])


class ReviewActionRequest(BaseModel):
    notes: str = ""


@router.get("/pending")
def list_pending_responses(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return _query_responses(db, only_pending=True)


@router.get("")
def list_all_responses(
    status: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return _query_responses(db, status_filter=status)


def _query_responses(
    db: Session, *, only_pending: bool = False, status_filter: Optional[str] = None
) -> dict:
    q = db.query(ResponseAction).options(joinedload(ResponseAction.incident))
    if only_pending:
        q = q.filter(ResponseAction.status == "pending_approval")
    elif status_filter:
        q = q.filter(ResponseAction.status == status_filter)

    rows = q.order_by(ResponseAction.created_at.desc()).all()
    users_map = {u.id: u.username for u in db.query(User).all()}
    return {
        "responses": [
            {
                "id": r.id,
                "action_code": r.action_code,
                "incident_id": r.incident_id,
                "incident_code": r.incident.incident_code if r.incident else None,
                "incident_title": r.incident.title if r.incident else None,
                "incident_severity": r.incident.severity if r.incident else "medium",
                "action_type": r.action_type,
                "target_resource": r.target_resource,
                "title": r.title,
                "description": r.description,
                "recommendation_reason": r.recommendation_reason,
                "risk_impact": r.risk_impact,
                "status": r.status,
                "requested_by_agent": r.requested_by_agent,
                "reviewed_by": users_map.get(r.reviewed_by_id),
                "review_notes": r.review_notes,
                "reviewed_at": r.reviewed_at.isoformat() if r.reviewed_at else None,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


def _find_action(db: Session, action_id: str) -> ResponseAction:
    act = (
        db.query(ResponseAction).filter(ResponseAction.id == int(action_id)).first()
        if action_id.isdigit()
        else db.query(ResponseAction).filter(ResponseAction.action_code == action_id.upper()).first()
    )
    if not act:
        raise HTTPException(status_code=404, detail="Response action not found")
    return act


@router.post("/{action_id}/approve")
async def approve_response_action(
    action_id: str,
    req: ReviewActionRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    act = _find_action(db, action_id)
    now = datetime.now(timezone.utc)
    act.status = "approved"
    act.reviewed_by_id = current_user.id
    act.review_notes = req.notes or "Approved by authorized SOC analyst"
    act.reviewed_at = now

    inc = db.query(Incident).filter(Incident.id == act.incident_id).first()
    if inc and inc.status in {"open", "investigating"}:
        inc.status = "contained"

    if inc:
        db.add(
            InvestigationLog(
                incident_id=inc.id,
                author_id=current_user.id,
                entry_type="risk_update",
                title=f"Response Action Approved: {act.action_code}",
                details=f"{act.title} — Approved by {current_user.username}. Notes: {act.review_notes}",
                event_timestamp=now,
            )
        )

    client_ip = request.client.host if request.client else "127.0.0.1"
    db.add(
        ResponseApproval(
            response_action_id=act.id,
            incident_id=act.incident_id,
            reviewer_id=current_user.id,
            reviewer_username=current_user.username,
            reviewer_role=current_user.role.name if current_user.role else "analyst",
            decision="approved",
            notes=act.review_notes or "",
            ip_address=client_ip,
            created_at=now,
        )
    )

    db.commit()
    record_audit_log(
        db,
        category="response_approval",
        action="approved_response_action",
        resource_type="response_action",
        resource_id=act.action_code,
        user=current_user,
        ip_address=request.client.host if request.client else "127.0.0.1",
        details={"incident_code": inc.incident_code if inc else "", "notes": act.review_notes},
    )
    await ws_manager.broadcast(
        "response_action_updated",
        {"action_code": act.action_code, "status": act.status, "reviewed_by": current_user.username},
    )
    return {"action_code": act.action_code, "status": act.status, "reviewed_by": current_user.username}


@router.post("/{action_id}/reject")
async def reject_response_action(
    action_id: str,
    req: ReviewActionRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    act = _find_action(db, action_id)
    now = datetime.now(timezone.utc)
    act.status = "rejected"
    act.reviewed_by_id = current_user.id
    act.review_notes = req.notes or "Rejected by SOC analyst"
    act.reviewed_at = now

    inc = db.query(Incident).filter(Incident.id == act.incident_id).first()
    if inc:
        db.add(
            InvestigationLog(
                incident_id=inc.id,
                author_id=current_user.id,
                entry_type="risk_update",
                title=f"Response Action Rejected: {act.action_code}",
                details=f"{act.title} — Rejected by {current_user.username}. Notes: {act.review_notes}",
                event_timestamp=now,
            )
        )

    client_ip = request.client.host if request.client else "127.0.0.1"
    db.add(
        ResponseApproval(
            response_action_id=act.id,
            incident_id=act.incident_id,
            reviewer_id=current_user.id,
            reviewer_username=current_user.username,
            reviewer_role=current_user.role.name if current_user.role else "analyst",
            decision="rejected",
            notes=act.review_notes or "",
            ip_address=client_ip,
            created_at=now,
        )
    )

    db.commit()
    record_audit_log(
        db,
        category="response_approval",
        action="rejected_response_action",
        resource_type="response_action",
        resource_id=act.action_code,
        user=current_user,
        ip_address=request.client.host if request.client else "127.0.0.1",
        details={"incident_code": inc.incident_code if inc else "", "notes": act.review_notes},
    )
    await ws_manager.broadcast(
        "response_action_updated",
        {"action_code": act.action_code, "status": act.status, "reviewed_by": current_user.username},
    )
    return {"action_code": act.action_code, "status": act.status, "reviewed_by": current_user.username}


@router.post("/{action_id}/investigate")
def request_additional_investigation(
    action_id: str,
    req: ReviewActionRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    act = _find_action(db, action_id)
    now = datetime.now(timezone.utc)
    act.status = "needs_investigation"
    act.reviewed_by_id = current_user.id
    act.review_notes = req.notes or "Additional investigation requested"
    act.reviewed_at = now
    client_ip = request.client.host if request.client else "127.0.0.1"
    db.add(
        ResponseApproval(
            response_action_id=act.id,
            incident_id=act.incident_id,
            reviewer_id=current_user.id,
            reviewer_username=current_user.username,
            reviewer_role=current_user.role.name if current_user.role else "analyst",
            decision="needs_investigation",
            notes=act.review_notes or "",
            ip_address=client_ip,
            created_at=now,
        )
    )
    db.commit()
    record_audit_log(
        db,
        category="investigation",
        action="requested_additional_investigation",
        resource_type="response_action",
        resource_id=act.action_code,
        user=current_user,
        ip_address=client_ip,
        details={"notes": act.review_notes},
    )
    return {"action_code": act.action_code, "status": act.status}


@router.get("/{action_id}/approvals")
def list_action_approvals(
    action_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    act = _find_action(db, action_id)
    rows = (
        db.query(ResponseApproval)
        .filter(ResponseApproval.response_action_id == act.id)
        .order_by(ResponseApproval.created_at.desc())
        .all()
    )
    return {
        "action_code": act.action_code,
        "approvals": [
            {
                "id": r.id,
                "reviewer_username": r.reviewer_username,
                "reviewer_role": r.reviewer_role,
                "decision": r.decision,
                "notes": r.notes,
                "ip_address": r.ip_address,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }
