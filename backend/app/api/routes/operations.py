import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session, joinedload
from app.chatbot.evaluator import get_eval_results_path, run_chatbot_accuracy_evaluation
from app.core.config import get_settings
from app.database.session import get_db
from app.ml.services.ml_engine import ml_engine
from app.models import (
    AgentExecution,
    ApplicationSetting,
    Asset,
    AuditLog,
    Incident,
    Notification,
    Role,
    SecurityEvent,
    User,
)
from app.reports.pdf_generator import generate_incident_pdf_report
from app.schemas.auth import UserCreateRequest, UserRoleUpdateRequest
from app.security.auth import (
    get_current_user,
    hash_password,
    record_audit_log,
    require_roles,
)

router = APIRouter(tags=["Analytics, Assets, Audit, Reports & Admin"])
settings = get_settings()


class SettingUpdateRequest(BaseModel):
    setting_value: str


@router.get("/api/analytics/overview")
def get_analytics_overview(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    events = db.query(SecurityEvent).all()
    incidents = db.query(Incident).all()
    executions = db.query(AgentExecution).all()

    # Daily event series
    now = datetime.now(timezone.utc)
    days = [(now - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(6, -1, -1)]
    daily = {d: {"date": d, "events": 0, "incidents": 0} for d in days}
    for e in events:
        d = e.detected_at.strftime("%Y-%m-%d")
        if d in daily:
            daily[d]["events"] += 1
    for inc in incidents:
        d = inc.created_at.strftime("%Y-%m-%d")
        if d in daily:
            daily[d]["incidents"] += 1

    cat_dist = defaultdict(int)
    sev_dist = defaultdict(int)
    resolved_cnt = 0
    for inc in incidents:
        cat_dist[inc.category] += 1
        sev_dist[inc.severity] += 1
        if inc.status == "resolved":
            resolved_cnt += 1

    # Agent performance metrics
    agent_stats: dict[str, dict[str, Any]] = defaultdict(lambda: {"runs": 0, "total_ms": 0, "failures": 0})
    for ex in executions:
        s = agent_stats[ex.agent_name]
        s["runs"] += 1
        s["total_ms"] += ex.duration_ms
        if ex.status == "failed":
            s["failures"] += 1

    agent_perf = [
        {
            "agent_name": name,
            "runs": st["runs"],
            "avg_duration_ms": round(st["total_ms"] / st["runs"], 1) if st["runs"] else 0,
            "success_rate_pct": round(((st["runs"] - st["failures"]) / st["runs"]) * 100, 1) if st["runs"] else 100.0,
        }
        for name, st in agent_stats.items()
    ]

    resolution_rate = round((resolved_cnt / len(incidents)) * 100, 1) if incidents else 0.0

    return {
        "daily_series": list(daily.values()),
        "threat_distribution": [{"category": k, "count": v} for k, v in cat_dist.items()],
        "incident_severity": [{"severity": k, "count": v} for k, v in sev_dist.items()],
        "agent_performance": agent_perf,
        "summary_metrics": {
            "total_events": len(events),
            "total_incidents": len(incidents),
            "resolution_rate_pct": resolution_rate,
            "avg_investigation_ms": round(sum(e.duration_ms for e in executions) / len(executions), 1)
            if executions
            else 0,
        },
        "ml_evaluation": ml_engine.get_models_status(),
    }


@router.get("/api/assets")
def list_assets(
    asset_type: Optional[str] = None,
    criticality: Optional[str] = None,
    q: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(Asset)
    if asset_type:
        query = query.filter(Asset.asset_type == asset_type)
    if criticality:
        query = query.filter(Asset.criticality == criticality)
    if q:
        term = q.strip()
        query = query.filter(
            (Asset.name.contains(term))
            | (Asset.asset_code.contains(term))
            | (Asset.hostname.contains(term))
            | (Asset.ip_address.contains(term))
        )

    assets = query.order_by(Asset.risk_score.desc()).all()
    incidents = db.query(Incident).all()
    inc_by_asset = defaultdict(list)
    for inc in incidents:
        if inc.affected_asset_id:
            inc_by_asset[inc.affected_asset_id].append(
                {"incident_code": inc.incident_code, "severity": inc.severity, "status": inc.status}
            )

    return {
        "assets": [
            {
                "id": a.id,
                "asset_code": a.asset_code,
                "name": a.name,
                "asset_type": a.asset_type,
                "hostname": a.hostname,
                "ip_address": a.ip_address,
                "owner": a.owner,
                "department": a.department,
                "criticality": a.criticality,
                "risk_score": a.risk_score,
                "status": a.status,
                "os_platform": a.os_platform,
                "related_incidents": inc_by_asset.get(a.id, []),
            }
            for a in assets
        ]
    }


@router.get("/api/audit-logs")
def list_audit_logs(
    category: Optional[str] = None,
    status: Optional[str] = None,
    q: Optional[str] = None,
    date_from: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(AuditLog)
    if category:
        query = query.filter(AuditLog.category == category)
    if status:
        query = query.filter(AuditLog.status == status)
    if q:
        term = q.strip()
        query = query.filter(
            (AuditLog.actor_username.contains(term))
            | (AuditLog.action.contains(term))
            | (AuditLog.resource_id.contains(term))
        )
    if date_from:
        query = query.filter(AuditLog.created_at >= date_from)

    rows = query.order_by(AuditLog.created_at.desc()).limit(200).all()
    return {
        "logs": [
            {
                "id": r.id,
                "actor_username": r.actor_username,
                "actor_role": r.actor_role,
                "category": r.category,
                "action": r.action,
                "resource_type": r.resource_type,
                "resource_id": r.resource_id,
                "status": r.status,
                "ip_address": r.ip_address,
                "details": r.details_json,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.get("/api/audit-logs/export")
def export_audit_logs_csv(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(500).all()
    lines = ["id,timestamp,actor,role,category,action,resource_type,resource_id,status,ip"]
    for r in rows:
        lines.append(
            f"{r.id},{r.created_at.isoformat()},{r.actor_username},{r.actor_role},{r.category},{r.action},{r.resource_type},{r.resource_id},{r.status},{r.ip_address}"
        )
    return PlainTextResponse(
        content="\n".join(lines),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=cybersentinel_audit_logs.csv"},
    )


@router.get("/api/reports")
def list_reports(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    incidents = db.query(Incident).order_by(Incident.created_at.desc()).all()
    return {
        "reports": [
            {
                "id": inc.id,
                "incident_code": inc.incident_code,
                "title": inc.title,
                "severity": inc.severity,
                "status": inc.status,
                "risk_score": inc.risk_score,
                "pdf_url": f"/api/reports/{inc.incident_code}/pdf",
                "created_at": inc.created_at.isoformat(),
            }
            for inc in incidents
        ]
    }


@router.get("/api/reports/{incident_id}/pdf")
def download_incident_pdf(
    incident_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inc = (
        db.query(Incident).filter(Incident.id == int(incident_id)).first()
        if incident_id.isdigit()
        else db.query(Incident).filter(Incident.incident_code == incident_id.upper()).first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    pdf_path = generate_incident_pdf_report(db, inc)
    record_audit_log(
        db,
        category="report",
        action="generated_incident_pdf",
        resource_type="incident",
        resource_id=inc.incident_code,
        user=current_user,
    )
    return FileResponse(
        path=str(pdf_path),
        media_type="application/pdf",
        filename=f"{inc.incident_code}_CyberSentinel_Report.pdf",
    )


@router.get("/api/notifications")
def list_notifications(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = db.query(Notification).order_by(Notification.created_at.desc()).limit(20).all()
    return {
        "notifications": [
            {
                "id": n.id,
                "severity": n.severity,
                "title": n.title,
                "message": n.message,
                "is_read": n.is_read,
                "created_at": n.created_at.isoformat(),
            }
            for n in rows
        ]
    }


@router.get("/api/admin/health")
def get_admin_health(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    gemini_configured = bool((settings.GEMINI_API_KEY or "").strip())
    db_ok = False
    counts = {"users": 0, "incidents": 0, "events": 0}
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
        counts = {
            "users": db.query(User).count(),
            "incidents": db.query(Incident).count(),
            "events": db.query(SecurityEvent).count(),
        }
    except Exception:
        db_ok = False

    return {
        "backend": "healthy" if db_ok else "degraded",
        "database": "connected" if db_ok else "unavailable",
        "demo_mode": settings.DEMO_MODE,
        "gemini_configured": gemini_configured,
        "gemini_model": settings.GEMINI_MODEL,
        "ml_models": ml_engine.get_models_status(),
        "counts": counts,
    }


@router.get("/api/admin/settings")
def list_settings(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = db.query(ApplicationSetting).all()
    return {
        "settings": [
            {
                "id": s.id,
                "setting_key": s.setting_key,
                "setting_value": "***REDACTED***" if s.is_secret else s.setting_value,
                "value_type": s.value_type,
                "category": s.category,
                "description": s.description,
                "updated_at": s.updated_at.isoformat(),
            }
            for s in rows
        ]
    }


@router.put("/api/admin/settings/{setting_key}")
def update_setting(
    setting_key: str,
    req: SettingUpdateRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    row = db.query(ApplicationSetting).filter(ApplicationSetting.setting_key == setting_key).first()
    if not row:
        raise HTTPException(status_code=404, detail="Setting not found")
    row.setting_value = req.setting_value
    row.updated_by_id = current_user.id
    db.commit()
    record_audit_log(
        db,
        category="config",
        action="setting_updated",
        resource_type="application_setting",
        resource_id=setting_key,
        user=current_user,
        details={"new_value": req.setting_value if not row.is_secret else "***"},
    )
    return {"setting_key": row.setting_key, "setting_value": row.setting_value}


@router.get("/api/admin/users")
def list_users(
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    users = db.query(User).options(joinedload(User.role)).all()
    roles = db.query(Role).all()
    return {
        "users": [
            {
                "id": u.id,
                "username": u.username,
                "email": u.email,
                "full_name": u.full_name,
                "role": u.role.name if u.role else "viewer",
                "is_active": u.is_active,
                "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
            }
            for u in users
        ],
        "roles": [{"id": r.id, "name": r.name, "description": r.description, "permissions": r.permissions_json} for r in roles],
    }


@router.post("/api/admin/users")
def create_user(
    req: UserCreateRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    if db.query(User).filter((User.username == req.username) | (User.email == req.email)).first():
        raise HTTPException(status_code=400, detail="Username or email already exists")
    role = db.query(Role).filter(Role.name == req.role_name).first()
    if not role:
        raise HTTPException(status_code=400, detail="Invalid role")
    u = User(
        username=req.username.strip(),
        email=req.email.strip(),
        full_name=req.full_name.strip(),
        password_hash=hash_password(req.password),
        role_id=role.id,
        is_active=True,
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    record_audit_log(
        db,
        category="config",
        action="user_created",
        resource_type="user",
        resource_id=u.username,
        user=current_user,
        details={"role": req.role_name},
    )
    return {"id": u.id, "username": u.username, "role": req.role_name}


@router.patch("/api/admin/users/{user_id}")
def update_user_role_or_status(
    user_id: int,
    req: UserRoleUpdateRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    u = db.query(User).filter(User.id == user_id).first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    if req.role_name:
        role = db.query(Role).filter(Role.name == req.role_name).first()
        if role:
            u.role_id = role.id
    if req.is_active is not None:
        u.is_active = req.is_active
    db.commit()
    record_audit_log(
        db,
        category="config",
        action="user_updated",
        resource_type="user",
        resource_id=u.username,
        user=current_user,
        details=req.model_dump(exclude_none=True),
    )
    return {"id": u.id, "username": u.username, "is_active": u.is_active}


@router.get("/api/admin/evaluations")
def get_chatbot_evaluations(
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    path = get_eval_results_path()
    if not path.exists():
        return {"available": False, "message": "No evaluation benchmark run persisted yet."}
    return {"available": True, **json.loads(path.read_text(encoding="utf-8"))}


@router.post("/api/admin/evaluations/run")
def trigger_chatbot_evaluation(
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    res = run_chatbot_accuracy_evaluation(db, user=current_user)
    record_audit_log(
        db,
        category="config",
        action="chatbot_evaluation_executed",
        resource_type="evaluation",
        resource_id="20-case-benchmark",
        user=current_user,
        details={"intent_accuracy": res["intent_accuracy"], "hallucination_rate": res["hallucination_rate"]},
    )
    return {"available": True, **res}
