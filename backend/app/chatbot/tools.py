from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from urllib.parse import urlparse
from sqlalchemy import or_
from sqlalchemy.orm import Session
from app.agents.tools import tool_analyze_phishing_artifacts
from app.ml.services.ml_engine import ml_engine
from app.models import (
    AgentExecution,
    AgentFinding,
    Asset,
    Incident,
    ResponseAction,
    SecurityEvent,
    ThreatIndicator,
    User,
)
from app.reports.pdf_generator import generate_incident_pdf_report
from app.services.threat_intel import threat_intel_hub
from app.workflows.orchestrator import run_multi_agent_workflow


def get_dashboard_stats(db: Session) -> dict[str, Any]:
    total_events = db.query(SecurityEvent).count()
    active_incidents = db.query(Incident).filter(Incident.status != "resolved").count()
    resolved_incidents = db.query(Incident).filter(Incident.status == "resolved").count()
    critical_incidents = (
        db.query(Incident).filter(Incident.severity == "critical", Incident.status != "resolved").count()
    )
    pending_approvals = db.query(ResponseAction).filter(ResponseAction.status == "pending_approval").count()
    return {
        "total_security_events": total_events,
        "active_incidents": active_incidents,
        "resolved_incidents": resolved_incidents,
        "critical_active_incidents": critical_incidents,
        "pending_approvals": pending_approvals,
    }


def get_active_incidents(db: Session, limit: int = 8) -> list[dict[str, Any]]:
    rows = (
        db.query(Incident)
        .filter(Incident.status != "resolved")
        .order_by(Incident.risk_score.desc(), Incident.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "incident_code": i.incident_code,
            "title": i.title,
            "category": i.category,
            "severity": i.severity,
            "status": i.status,
            "risk_score": i.risk_score,
            "confidence_score": i.confidence_score,
        }
        for i in rows
    ]


def search_incidents(db: Session, query: str, limit: int = 8) -> list[dict[str, Any]]:
    term = query.strip()
    q = db.query(Incident)
    if term:
        q = q.filter(
            or_(
                Incident.incident_code.contains(term.upper()),
                Incident.title.contains(term),
                Incident.category.contains(term.lower()),
                Incident.severity.contains(term.lower()),
            )
        )
    rows = q.order_by(Incident.created_at.desc()).limit(limit).all()
    return [
        {
            "incident_code": i.incident_code,
            "title": i.title,
            "severity": i.severity,
            "status": i.status,
            "risk_score": i.risk_score,
        }
        for i in rows
    ]


def get_incident_details(db: Session, incident_code: str) -> Optional[dict[str, Any]]:
    inc = db.query(Incident).filter(Incident.incident_code == incident_code.upper()).first()
    if not inc:
        return None
    event = db.query(SecurityEvent).filter(SecurityEvent.id == inc.source_event_id).first() if inc.source_event_id else None
    asset = db.query(Asset).filter(Asset.id == inc.affected_asset_id).first() if inc.affected_asset_id else None
    findings = (
        db.query(AgentFinding)
        .filter(AgentFinding.incident_id == inc.id)
        .order_by(AgentFinding.created_at.desc())
        .limit(12)
        .all()
    )
    indicators = db.query(ThreatIndicator).filter(ThreatIndicator.related_incident_id == inc.id).all()
    actions = db.query(ResponseAction).filter(ResponseAction.incident_id == inc.id).all()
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
            "ml_summary": inc.ml_summary_json or {},
            "attack_sequence": inc.attack_sequence_json or [],
            "mitre_techniques": inc.mitre_techniques_json or [],
            "risk_breakdown": inc.risk_breakdown_json or {},
            "correlation_reason": inc.correlation_reason,
        },
        "source_event": {
            "event_code": event.event_code,
            "source_ip": event.source_ip,
            "user_identifier": event.user_identifier,
            "source_origin": event.source_origin,
            "ml_prediction": event.ml_prediction_json or {},
        }
        if event
        else None,
        "affected_asset": {
            "asset_code": asset.asset_code,
            "name": asset.name,
            "hostname": asset.hostname,
            "criticality": asset.criticality,
            "risk_score": asset.risk_score,
        }
        if asset
        else None,
        "findings": [
            {
                "evidence_id": f.evidence_id,
                "agent": f.agent_name,
                "severity": f.severity,
                "confidence": f.confidence,
                "confidence_category": f.confidence_category,
                "verification_status": f.verification_status,
                "source_attribution": f.source_attribution,
                "title": f.title,
                "summary": f.summary,
            }
            for f in findings
        ],
        "indicators": [
            {
                "value": i.indicator_value,
                "type": i.indicator_type,
                "classification": i.classification,
                "severity": i.severity,
                "source_type": i.source_type,
                "source_name": i.source_name,
                "is_blocked": i.is_blocked,
            }
            for i in indicators
        ],
        "response_actions": [
            {
                "action_code": a.action_code,
                "title": a.title,
                "status": a.status,
                "risk_impact": a.risk_impact,
                "target_resource": a.target_resource,
            }
            for a in actions
        ],
    }


def search_alerts(
    db: Session,
    *,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    query: Optional[str] = None,
    today_only: bool = False,
    limit: int = 10,
) -> list[dict[str, Any]]:
    q = db.query(SecurityEvent)
    if severity:
        q = q.filter(SecurityEvent.severity == severity.lower())
    if category:
        q = q.filter(SecurityEvent.event_type == category.lower())
    if today_only:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
        q = q.filter(SecurityEvent.detected_at >= cutoff)
    if query:
        term = query.strip()
        q = q.filter(
            or_(
                SecurityEvent.title.contains(term),
                SecurityEvent.event_code.contains(term),
                SecurityEvent.source_ip.contains(term),
            )
        )
    rows = q.order_by(SecurityEvent.detected_at.desc()).limit(limit).all()
    return [
        {
            "event_code": r.event_code,
            "category": r.event_type,
            "severity": r.severity,
            "status": r.status,
            "source_origin": r.source_origin,
            "source_ip": r.source_ip,
            "title": r.title,
            "detected_at": r.detected_at.isoformat(),
        }
        for r in rows
    ]


def lookup_indicator(db: Session, value: str, ioc_type: str, query_external: bool = False) -> dict[str, Any]:
    res = threat_intel_hub.lookup_indicator(db, ioc_type=ioc_type, value=value, query_external=query_external)
    related_events = (
        db.query(SecurityEvent)
        .filter(or_(SecurityEvent.source_ip == value, SecurityEvent.destination_ip == value))
        .order_by(SecurityEvent.detected_at.desc())
        .limit(5)
        .all()
    )
    related_incidents = []
    for m in res.get("local_records", []):
        ti = db.query(ThreatIndicator).filter(ThreatIndicator.id == m["id"]).first()
        if ti and ti.related_incident_id:
            inc = db.query(Incident).filter(Incident.id == ti.related_incident_id).first()
            if inc:
                related_incidents.append(inc.incident_code)
    return {
        **res,
        "related_events": [{"event_code": e.event_code, "title": e.title, "severity": e.severity} for e in related_events],
        "related_incidents": sorted(set(related_incidents)),
    }


def analyse_ip(db: Session, ip: str, query_external: bool = False) -> dict[str, Any]:
    return lookup_indicator(db, ip, "ip", query_external=query_external)


def analyse_domain(db: Session, domain: str, query_external: bool = False) -> dict[str, Any]:
    ti = lookup_indicator(db, domain.lower(), "domain", query_external=query_external)
    lexical = tool_analyze_phishing_artifacts({}, [f"http://{domain}"])
    return {**ti, "lexical_analysis": lexical["url_characteristics"][0] if lexical["url_characteristics"] else {}}


def analyse_url(db: Session, url: str, query_external: bool = False) -> dict[str, Any]:
    ti = lookup_indicator(db, url, "url", query_external=query_external)
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    domain_ti = lookup_indicator(db, host, "domain", query_external=False) if host else {}
    lexical = tool_analyze_phishing_artifacts({}, [url])
    return {
        **ti,
        "domain_correlation": domain_ti.get("local_records", []),
        "lexical_analysis": lexical["url_characteristics"][0] if lexical["url_characteristics"] else {},
        "safety_note": "URL inspected statically via lexical/TI lookup and was NEVER visited or fetched.",
    }


def analyse_file_hash(db: Session, sha256: str, query_external: bool = False) -> dict[str, Any]:
    return lookup_indicator(db, sha256.lower(), "sha256", query_external=query_external)


def analyse_phishing_email(
    db: Session,
    *,
    sender: str = "unknown@external.invalid",
    reply_to: str = "",
    subject: str = "",
    body: str = "",
    urls: Optional[list[str]] = None,
) -> dict[str, Any]:
    return ml_engine.predict_phishing(
        sender=sender,
        reply_to=reply_to or sender,
        subject=subject,
        body=body,
        urls=urls or [],
    )


def get_agent_status(db: Session) -> list[dict[str, Any]]:
    rows = db.query(AgentExecution).order_by(AgentExecution.started_at.desc()).limit(35).all()
    latest: dict[str, dict[str, Any]] = {}
    for r in rows:
        if r.agent_name not in latest:
            latest[r.agent_name] = {
                "agent_name": r.agent_name,
                "agent_role": r.agent_role,
                "status": r.status,
                "assigned_task": r.assigned_task,
                "duration_ms": r.duration_ms,
                "started_at": r.started_at.isoformat(),
            }
    return list(latest.values())


def get_agent_findings(
    db: Session, *, agent_name: Optional[str] = None, incident_code: Optional[str] = None, limit: int = 8
) -> list[dict[str, Any]]:
    q = db.query(AgentFinding)
    if agent_name:
        q = q.filter(AgentFinding.agent_name == agent_name)
    if incident_code:
        inc = db.query(Incident).filter(Incident.incident_code == incident_code.upper()).first()
        if inc:
            q = q.filter(AgentFinding.incident_id == inc.id)
    rows = q.order_by(AgentFinding.created_at.desc()).limit(limit).all()
    return [
        {
            "evidence_id": f.evidence_id,
            "agent_name": f.agent_name,
            "title": f.title,
            "severity": f.severity,
            "confidence_category": f.confidence_category,
            "summary": f.summary,
            "created_at": f.created_at.isoformat(),
        }
        for f in rows
    ]


def get_asset_details(db: Session, query: Optional[str] = None, limit: int = 6) -> list[dict[str, Any]]:
    q = db.query(Asset)
    if query:
        term = query.strip()
        q = q.filter(
            or_(
                Asset.asset_code.contains(term.upper()),
                Asset.name.contains(term),
                Asset.hostname.contains(term),
                Asset.ip_address.contains(term),
            )
        )
    rows = q.order_by(Asset.risk_score.desc()).limit(limit).all()
    return [
        {
            "asset_code": a.asset_code,
            "name": a.name,
            "asset_type": a.asset_type,
            "hostname": a.hostname,
            "ip_address": a.ip_address,
            "criticality": a.criticality,
            "risk_score": a.risk_score,
            "status": a.status,
        }
        for a in rows
    ]


def get_network_events(db: Session, limit: int = 8) -> list[dict[str, Any]]:
    return search_alerts(db, limit=limit)


def get_model_prediction(domain: str, payload: dict[str, Any]) -> dict[str, Any]:
    if domain == "phishing":
        return ml_engine.predict_phishing(
            sender=str(payload.get("sender", "")),
            reply_to=str(payload.get("reply_to", "")),
            subject=str(payload.get("subject", "")),
            body=str(payload.get("body", "")),
            urls=list(payload.get("urls") or []),
        )
    if domain == "intrusion":
        return ml_engine.predict_intrusion(payload)
    if domain == "malware":
        return ml_engine.predict_malware_static(
            filename=str(payload.get("filename", "sample.bin")),
            static_strings_text=str(payload.get("static_strings_text", "")),
        )
    return {"error": f"Unsupported ML domain: {domain}"}


def start_investigation(
    db: Session,
    *,
    trigger_type: str,
    payload: dict[str, Any],
    incident_code: Optional[str] = None,
    user: Optional[User] = None,
) -> dict[str, Any]:
    inc = None
    if incident_code:
        inc = db.query(Incident).filter(Incident.incident_code == incident_code.upper()).first()
    return run_multi_agent_workflow(
        db,
        trigger_type=trigger_type,
        payload=payload,
        ml_result=(inc.ml_summary_json or {}) if inc else {},
        incident=inc,
        asset_id=inc.affected_asset_id if inc else None,
        create_incident_if_missing=(inc is None),
        actor_user_id=user.id if user else None,
    )


def create_response_recommendation(db: Session, incident_code: str) -> dict[str, Any]:
    inc = db.query(Incident).filter(Incident.incident_code == incident_code.upper()).first()
    if not inc:
        return {"found": False, "incident_code": incident_code}
    actions = db.query(ResponseAction).filter(ResponseAction.incident_id == inc.id).all()
    return {
        "found": True,
        "incident_code": inc.incident_code,
        "incident_status": inc.status,
        "requires_human_approval": True,
        "actions": [
            {
                "action_code": a.action_code,
                "title": a.title,
                "status": a.status,
                "risk_impact": a.risk_impact,
                "target_resource": a.target_resource,
            }
            for a in actions
        ],
    }


def generate_incident_report(db: Session, incident_code: str) -> dict[str, Any]:
    inc = db.query(Incident).filter(Incident.incident_code == incident_code.upper()).first()
    if not inc:
        return {"generated": False, "error": f"Incident {incident_code} not found"}
    pdf_path = generate_incident_pdf_report(db, inc)
    return {
        "generated": True,
        "incident_code": inc.incident_code,
        "pdf_url": f"/api/reports/{inc.incident_code}/pdf",
        "filename": pdf_path.name,
    }
