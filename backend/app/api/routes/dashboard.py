from collections import defaultdict
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.database.session import get_db
from app.ml.services.ml_engine import ml_engine
from app.models import (
    AgentExecution,
    Asset,
    AuditLog,
    Incident,
    ResponseAction,
    SecurityEvent,
    ThreatIndicator,
    User,
)
from app.security.auth import get_current_user

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])
settings = get_settings()


@router.get("/stats")
def get_dashboard_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    total_events = db.query(SecurityEvent).count()
    active_incidents = db.query(Incident).filter(Incident.status != "resolved").count()
    resolved_incidents = db.query(Incident).filter(Incident.status == "resolved").count()
    critical_threats = (
        db.query(Incident)
        .filter(Incident.severity == "critical", Incident.status != "resolved")
        .count()
    )
    phishing_detections = db.query(SecurityEvent).filter(SecurityEvent.event_type == "phishing").count()
    intrusion_attempts = db.query(SecurityEvent).filter(SecurityEvent.event_type == "intrusion").count()
    malware_detections = db.query(SecurityEvent).filter(SecurityEvent.event_type == "malware").count()

    pending_approvals = (
        db.query(ResponseAction).filter(ResponseAction.status == "pending_approval").count()
    )
    approved_actions = db.query(ResponseAction).filter(ResponseAction.status.in_(["approved", "executed"])).count()
    total_actions = db.query(ResponseAction).count()
    containment_pct = round((approved_actions / total_actions) * 100, 1) if total_actions else 100.0

    # Severity distribution from actual Incident records
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for inc in db.query(Incident).all():
        sev_counts[inc.severity] = sev_counts.get(inc.severity, 0) + 1

    # Top Threat Indicators
    top_iocs = (
        db.query(ThreatIndicator)
        .order_by(ThreatIndicator.confidence.desc(), ThreatIndicator.last_seen_at.desc())
        .limit(6)
        .all()
    )

    # Latest Agent Execution Status
    recent_agents = (
        db.query(AgentExecution)
        .order_by(AgentExecution.started_at.desc())
        .limit(14)
        .all()
    )
    agent_latest = {}
    for ex in recent_agents:
        if ex.agent_name not in agent_latest:
            agent_latest[ex.agent_name] = {
                "agent_name": ex.agent_name,
                "agent_role": ex.agent_role,
                "status": ex.status,
                "progress_pct": ex.progress_pct,
                "duration_ms": ex.duration_ms,
                "assigned_task": ex.assigned_task,
                "last_activity": ex.started_at.isoformat(),
            }

    # Recent analyst activities
    recent_audits = (
        db.query(AuditLog)
        .order_by(AuditLog.created_at.desc())
        .limit(8)
        .all()
    )

    # Incident response timeline
    recent_incidents = (
        db.query(Incident)
        .order_by(Incident.created_at.desc())
        .limit(6)
        .all()
    )

    return {
        "kpis": {
            "total_security_events": total_events,
            "active_incidents": active_incidents,
            "critical_threats": critical_threats,
            "phishing_detections": phishing_detections,
            "malware_detections": malware_detections,
            "intrusion_attempts": intrusion_attempts,
            "resolved_incidents": resolved_incidents,
            "pending_approvals": pending_approvals,
            "containment_progress_pct": containment_pct,
        },
        "severity_distribution": [
            {"name": k.upper(), "key": k, "value": v} for k, v in sev_counts.items()
        ],
        "top_threat_indicators": [
            {
                "id": i.id,
                "indicator_value": i.indicator_value,
                "indicator_type": i.indicator_type,
                "classification": i.classification,
                "severity": i.severity,
                "confidence": i.confidence,
                "source_type": i.source_type,
                "is_blocked": i.is_blocked,
            }
            for i in top_iocs
        ],
        "agent_execution_status": list(agent_latest.values()),
        "recent_analyst_activities": [
            {
                "id": a.id,
                "actor": a.actor_username,
                "role": a.actor_role,
                "category": a.category,
                "action": a.action,
                "resource": f"{a.resource_type}:{a.resource_id}",
                "status": a.status,
                "created_at": a.created_at.isoformat(),
            }
            for a in recent_audits
        ],
        "incident_timeline": [
            {
                "incident_code": inc.incident_code,
                "title": inc.title,
                "category": inc.category,
                "severity": inc.severity,
                "status": inc.status,
                "risk_score": inc.risk_score,
                "created_at": inc.created_at.isoformat(),
            }
            for inc in recent_incidents
        ],
        "demo_mode": settings.DEMO_MODE,
    }


@router.get("/threat-trends")
def get_threat_trends(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    days = [(now - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(6, -1, -1)]
    buckets: dict[str, dict[str, int]] = {
        d: {"date": d, "phishing": 0, "intrusion": 0, "malware": 0, "network": 0, "total": 0}
        for d in days
    }
    events = db.query(SecurityEvent).all()
    for ev in events:
        d = ev.detected_at.strftime("%Y-%m-%d")
        if d in buckets:
            et = ev.event_type if ev.event_type in buckets[d] else "network"
            buckets[d][et] += 1
            buckets[d]["total"] += 1

    # Network traffic overview derived from assets & events
    traffic_buckets = defaultdict(lambda: {"phishing": 0, "intrusion": 0, "malware": 0, "network": 0})
    for ev in events:
        traffic_buckets[ev.severity][ev.event_type if ev.event_type in {"phishing", "intrusion", "malware"} else "network"] += 1

    return {
        "daily_events": list(buckets.values()),
        "severity_by_category": [
            {"severity": sev.upper(), **vals} for sev, vals in traffic_buckets.items()
        ],
    }


@router.get("/system-health")
def get_system_health(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ml_status = ml_engine.get_models_status()
    db_ok = False
    total_assets = 0
    healthy_assets = 0
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
        total_assets = db.query(Asset).count()
        healthy_assets = db.query(Asset).filter(Asset.status == "healthy").count()
    except Exception:
        db_ok = False

    gemini_configured = bool((settings.GEMINI_API_KEY or "").strip())
    engine_label = "SQLite" if settings.DATABASE_URL.startswith("sqlite") else "MySQL 8"

    return {
        "database": {"status": "connected" if db_ok else "unavailable", "engine": engine_label},
        "backend": {"status": "operational" if db_ok else "degraded", "demo_mode": settings.DEMO_MODE},
        "ai_provider": {
            "provider": "Google Gemini",
            "configured": gemini_configured,
            "mode": "gemini" if gemini_configured else "deterministic_fallback",
        },
        "ml_models": ml_status,
        "asset_health": {
            "total": total_assets,
            "healthy": healthy_assets,
            "monitoring_or_alerting": max(0, total_assets - healthy_assets),
        },
    }
