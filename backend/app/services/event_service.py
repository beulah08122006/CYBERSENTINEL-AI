import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from sqlalchemy.orm import Session
from app.ml.services.ml_engine import ml_engine
from app.models import Asset, AuditLog, Incident, InvestigationLog, SecurityEvent, User


def compute_event_hash(
    *,
    event_type: str,
    source_ip: str,
    destination_ip: str,
    user_identifier: str,
    title: str,
    raw_payload: dict[str, Any],
) -> str:
    canonical = json.dumps(
        {
            "event_type": event_type,
            "source_ip": source_ip.strip(),
            "destination_ip": destination_ip.strip(),
            "user_identifier": user_identifier.strip().lower(),
            "title": title.strip(),
            "raw_payload": raw_payload,
        },
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _classify_and_score(
    event_type: str,
    raw_payload: dict[str, Any],
    requested_severity: Optional[str],
) -> tuple[str, Optional[dict[str, Any]]]:
    ml_pred: Optional[dict[str, Any]] = None
    severity = requested_severity or "medium"

    if event_type == "phishing" and any(k in raw_payload for k in ("subject", "email_body", "body", "sender")):
        ml_pred = ml_engine.predict_phishing(
            sender=str(raw_payload.get("sender", "unknown@external.invalid")),
            reply_to=str(raw_payload.get("reply_to", raw_payload.get("sender", ""))),
            subject=str(raw_payload.get("subject", "Security Event")),
            body=str(raw_payload.get("email_body", raw_payload.get("body", ""))),
            urls=list(raw_payload.get("urls") or []),
        )
        prob = float(ml_pred.get("probability", 0.5))
        if not requested_severity:
            severity = "critical" if prob >= 0.85 else ("high" if prob >= 0.6 else ("medium" if prob >= 0.4 else "low"))
    elif event_type == "intrusion" and any(
        k in raw_payload for k in ("failed_login_freq", "login_hour_deviation", "ip_change_freq", "access_pattern_deviation")
    ):
        ml_pred = ml_engine.predict_intrusion(raw_payload)
        score = float(ml_pred.get("anomaly_score", 0.2))
        if not requested_severity:
            severity = "critical" if score >= 0.85 else ("high" if score >= 0.6 else ("medium" if score >= 0.45 else "low"))
    elif event_type == "malware" and ("filename" in raw_payload or "static_strings_text" in raw_payload):
        ml_pred = ml_engine.predict_malware_static(
            filename=str(raw_payload.get("filename", "artifact.bin")),
            file_size_kb=raw_payload.get("file_size_kb"),
            is_signed=bool(raw_payload.get("is_signed", False)),
            known_malicious_hash=bool(raw_payload.get("known_malicious_hash", False)),
            static_strings_text=str(raw_payload.get("static_strings_text", "")),
        )
        prob = float(ml_pred.get("probability", 0.5))
        if not requested_severity:
            severity = "critical" if prob >= 0.85 else ("high" if prob >= 0.6 else ("medium" if prob >= 0.4 else "low"))

    return severity, ml_pred


def _correlate_incident(
    db: Session,
    *,
    event: SecurityEvent,
    asset: Optional[Asset],
) -> tuple[Optional[Incident], Optional[str]]:
    """Explainably correlate an ingested event to an existing active incident if matching IOCs/assets exist."""
    window_start = datetime.now(timezone.utc) - timedelta(hours=24)
    active_incidents = (
        db.query(Incident)
        .filter(Incident.status.in_(["open", "investigating", "reopened"]), Incident.created_at >= window_start)
        .order_by(Incident.created_at.desc())
        .all()
    )

    for inc in active_incidents:
        reasons: list[str] = []
        if asset and inc.affected_asset_id == asset.id:
            reasons.append(f"Shared affected asset ({asset.asset_code})")
        if event.source_ip and inc.source_event_id:
            src_ev = db.query(SecurityEvent).filter(SecurityEvent.id == inc.source_event_id).first()
            if src_ev and src_ev.source_ip and src_ev.source_ip == event.source_ip:
                reasons.append(f"Matching source IP ({event.source_ip})")
            if src_ev and event.user_identifier and src_ev.user_identifier == event.user_identifier:
                reasons.append(f"Matching target account ({event.user_identifier})")
        if reasons:
            reason_text = "; ".join(reasons)
            db.add(
                InvestigationLog(
                    incident_id=inc.id,
                    agent_name="correlation_engine",
                    entry_type="correlation",
                    title=f"Correlated Event {event.event_code}",
                    details=f"{event.title} — Correlation logic: {reason_text}",
                    evidence_json={"event_code": event.event_code, "source_origin": event.source_origin, "reasons": reasons},
                    event_timestamp=datetime.now(timezone.utc),
                )
            )
            if not inc.correlation_reason:
                inc.correlation_reason = reason_text
            return inc, reason_text
    return None, None


def ingest_security_event(
    db: Session,
    *,
    event_type: str,
    title: str,
    source_ip: str = "",
    destination_ip: str = "",
    user_identifier: str = "",
    asset_code: Optional[str] = None,
    severity: Optional[str] = None,
    source_origin: str = "real",
    raw_payload: Optional[dict[str, Any]] = None,
    mitre_techniques: Optional[list[dict[str, Any]]] = None,
    allow_duplicate: bool = False,
    actor: Optional[User] = None,
    client_ip: str = "127.0.0.1",
) -> dict[str, Any]:
    payload = dict(raw_payload or {})
    ev_hash = compute_event_hash(
        event_type=event_type,
        source_ip=source_ip,
        destination_ip=destination_ip,
        user_identifier=user_identifier,
        title=title,
        raw_payload=payload,
    )

    if not allow_duplicate:
        dup_cutoff = datetime.now(timezone.utc) - timedelta(minutes=15)
        existing = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.event_hash == ev_hash, SecurityEvent.detected_at >= dup_cutoff)
            .first()
        )
        if existing:
            return {
                "duplicate": True,
                "event": {
                    "id": existing.id,
                    "event_code": existing.event_code,
                    "event_type": existing.event_type,
                    "severity": existing.severity,
                    "source_origin": existing.source_origin,
                    "status": existing.status,
                    "detected_at": existing.detected_at.isoformat(),
                },
                "correlated_incident": None,
                "ml_prediction": existing.ml_prediction_json,
            }

    asset = None
    if asset_code:
        asset = db.query(Asset).filter(Asset.asset_code == asset_code.upper()).first()
    if not asset and destination_ip:
        asset = db.query(Asset).filter(Asset.ip_address == destination_ip.strip()).first()

    computed_severity, ml_pred = _classify_and_score(event_type, payload, severity)

    ev = SecurityEvent(
        event_code=f"EVT-{uuid.uuid4().hex[:8].upper()}",
        event_type=event_type,
        source_ip=source_ip.strip(),
        destination_ip=destination_ip.strip() or (asset.ip_address if asset else ""),
        user_identifier=user_identifier.strip(),
        asset_id=asset.id if asset else None,
        severity=computed_severity,
        title=title.strip()[:255],
        raw_payload_json=payload,
        ml_prediction_json=ml_pred,
        source_origin=source_origin,
        event_hash=ev_hash,
        mitre_techniques_json=mitre_techniques or [],
        status="escalated" if computed_severity in {"critical", "high"} else "new",
        detected_at=datetime.now(timezone.utc),
    )
    db.add(ev)
    db.flush()

    correlated_inc, corr_reason = _correlate_incident(db, event=ev, asset=asset)

    db.add(
        AuditLog(
            actor_user_id=actor.id if actor else None,
            actor_username=actor.username if actor else "ingestion_pipeline",
            actor_role=actor.role.name if actor and actor.role else "system",
            category="investigation",
            action="security_event_ingested",
            resource_type="security_event",
            resource_id=ev.event_code,
            status="success",
            ip_address=client_ip,
            details_json={
                "source_origin": source_origin,
                "severity": computed_severity,
                "correlated_incident": correlated_inc.incident_code if correlated_inc else None,
            },
        )
    )
    db.commit()
    db.refresh(ev)
    if ml_pred:
        mkey_map = {"phishing": "phishing_rf", "intrusion": "intrusion_if", "malware": "malware_rf"}
        mkey = mkey_map.get(event_type)
        if mkey:
            ml_engine.record_prediction(db, model_key=mkey, prediction_result=ml_pred, security_event_id=ev.id)

    return {
        "duplicate": False,
        "event": {
            "id": ev.id,
            "event_code": ev.event_code,
            "event_type": ev.event_type,
            "severity": ev.severity,
            "source_origin": ev.source_origin,
            "status": ev.status,
            "title": ev.title,
            "source_ip": ev.source_ip,
            "destination_ip": ev.destination_ip,
            "detected_at": ev.detected_at.isoformat(),
        },
        "correlated_incident": {
            "incident_code": correlated_inc.incident_code,
            "reason": corr_reason,
        }
        if correlated_inc
        else None,
        "ml_prediction": ml_pred,
        "_orm_event": ev,
        "_asset_id": asset.id if asset else None,
    }
