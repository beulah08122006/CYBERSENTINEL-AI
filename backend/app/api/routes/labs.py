import uuid
from typing import Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.core.websocket import ws_manager
from app.database.session import get_db
from app.ml.services.ml_engine import ml_engine
from app.models import Asset, SecurityEvent, User
from app.security.auth import get_current_user, record_audit_log, require_roles
from app.services.event_service import compute_event_hash
from app.workflows.orchestrator import run_multi_agent_workflow

router = APIRouter(tags=["Detection Labs"])


class PhishingAnalyzeRequest(BaseModel):
    sender: str = Field(min_length=3, max_length=191)
    reply_to: str = Field(default="", max_length=191)
    recipient: str = Field(default="employee@corp.local", max_length=191)
    subject: str = Field(min_length=2, max_length=255)
    body: str = Field(min_length=5, max_length=20000)
    source_ip: str = Field(default="185.220.101.44", max_length=64)
    urls: list[str] = Field(default_factory=list)
    run_agents: bool = True


class IntrusionAnalyzeRequest(BaseModel):
    user_identifier: str = Field(min_length=2, max_length=128)
    source_ip: str = Field(min_length=3, max_length=64)
    destination_host: str = Field(default="idp-core-01.corp.local", max_length=128)
    failed_login_freq: int = Field(ge=0, le=500, default=0)
    login_hour_deviation: float = Field(ge=0.0, le=12.0, default=1.0)
    ip_change_freq: int = Field(ge=0, le=50, default=0)
    device_change_freq: int = Field(ge=0, le=20, default=0)
    access_pattern_deviation: float = Field(ge=0.0, le=1.0, default=0.1)
    session_velocity_score: float = Field(ge=0.0, le=10.0, default=1.0)
    run_agents: bool = True


@router.post("/api/phishing/analyze")
async def analyze_phishing(
    req: PhishingAnalyzeRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    ml_pred = ml_engine.predict_phishing(
        sender=req.sender,
        reply_to=req.reply_to or req.sender,
        subject=req.subject,
        body=req.body,
        urls=req.urls,
    )

    prob = float(ml_pred.get("probability", 0.5))
    sev = "critical" if prob >= 0.85 else ("high" if prob >= 0.6 else ("medium" if prob >= 0.4 else "low"))
    asset = db.query(Asset).filter(Asset.asset_code == "AST-GW-01").first()

    raw_payload = {
        "sender": req.sender,
        "reply_to": req.reply_to or req.sender,
        "recipient": req.recipient,
        "subject": req.subject,
        "email_body": req.body,
        "source_ip": req.source_ip,
        "urls": ml_pred.get("extracted_urls", []),
    }
    ev = SecurityEvent(
        event_code=f"EVT-{uuid.uuid4().hex[:8].upper()}",
        event_type="phishing",
        source_ip=req.source_ip,
        destination_ip=asset.ip_address if asset else "10.10.1.10",
        user_identifier=req.recipient,
        asset_id=asset.id if asset else None,
        severity=sev,
        title=f"Phishing Analysis: {req.subject[:120]}",
        raw_payload_json=raw_payload,
        ml_prediction_json=ml_pred,
        source_origin="real",
        event_hash=compute_event_hash(
            event_type="phishing",
            source_ip=req.source_ip,
            destination_ip=asset.ip_address if asset else "10.10.1.10",
            user_identifier=req.recipient,
            title=f"Phishing Analysis: {req.subject[:120]}",
            raw_payload=raw_payload,
        ),
        status="escalated" if prob >= 0.5 else "resolved",
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)
    ml_engine.record_prediction(db, model_key="phishing_rf", prediction_result=ml_pred, security_event_id=ev.id)

    workflow = None
    if req.run_agents and prob >= 0.45:
        workflow = run_multi_agent_workflow(
            db,
            trigger_type="phishing",
            payload=ev.raw_payload_json,
            ml_result=ml_pred,
            security_event_id=ev.id,
            asset_id=asset.id if asset else None,
            create_incident_if_missing=True,
        )

    record_audit_log(
        db,
        category="ml_analysis",
        action="phishing_email_analyzed",
        resource_type="security_event",
        resource_id=ev.event_code,
        user=current_user,
        ip_address=request.client.host if request.client else "127.0.0.1",
        details={"prediction": ml_pred["prediction"], "probability": ml_pred["probability"]},
    )

    await ws_manager.broadcast(
        "phishing_analyzed",
        {
            "event_code": ev.event_code,
            "prediction": ml_pred["prediction"],
            "probability": ml_pred["probability"],
            "incident": workflow.get("incident") if workflow else None,
        },
    )

    return {
        "event": {
            "id": ev.id,
            "event_code": ev.event_code,
            "severity": ev.severity,
            "detected_at": ev.detected_at.isoformat(),
        },
        "ml_analysis": ml_pred,
        "workflow": workflow,
    }


@router.post("/api/login/analyze")
async def analyze_login_event(
    req: IntrusionAnalyzeRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    ml_pred = ml_engine.predict_intrusion(req.model_dump())
    score = float(ml_pred.get("anomaly_score", 0.2))
    sev = "critical" if score >= 0.85 else ("high" if score >= 0.6 else ("medium" if score >= 0.45 else "low"))
    asset = db.query(Asset).filter(Asset.asset_code == "AST-SRV-01").first()

    raw_payload = req.model_dump()
    ev = SecurityEvent(
        event_code=f"EVT-{uuid.uuid4().hex[:8].upper()}",
        event_type="intrusion",
        source_ip=req.source_ip,
        destination_ip=asset.ip_address if asset else "10.20.4.15",
        user_identifier=req.user_identifier,
        asset_id=asset.id if asset else None,
        severity=sev,
        title=f"Login Anomaly Check: {req.user_identifier} from {req.source_ip}",
        raw_payload_json=raw_payload,
        ml_prediction_json=ml_pred,
        source_origin="real",
        event_hash=compute_event_hash(
            event_type="intrusion",
            source_ip=req.source_ip,
            destination_ip=asset.ip_address if asset else "10.20.4.15",
            user_identifier=req.user_identifier,
            title=f"Login Anomaly Check: {req.user_identifier} from {req.source_ip}",
            raw_payload=raw_payload,
        ),
        status="escalated" if ml_pred["prediction"] == "anomalous" else "resolved",
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)
    ml_engine.record_prediction(db, model_key="intrusion_if", prediction_result=ml_pred, security_event_id=ev.id)

    workflow = None
    if req.run_agents and ml_pred["prediction"] == "anomalous":
        workflow = run_multi_agent_workflow(
            db,
            trigger_type="intrusion",
            payload=req.model_dump(),
            ml_result=ml_pred,
            security_event_id=ev.id,
            asset_id=asset.id if asset else None,
            create_incident_if_missing=True,
        )

    record_audit_log(
        db,
        category="ml_analysis",
        action="login_event_analyzed",
        resource_type="security_event",
        resource_id=ev.event_code,
        user=current_user,
        ip_address=request.client.host if request.client else "127.0.0.1",
        details={"prediction": ml_pred["prediction"], "anomaly_score": ml_pred["anomaly_score"]},
    )

    await ws_manager.broadcast(
        "intrusion_analyzed",
        {"event_code": ev.event_code, "prediction": ml_pred["prediction"], "score": score},
    )

    return {
        "event": {
            "id": ev.id,
            "event_code": ev.event_code,
            "severity": ev.severity,
            "detected_at": ev.detected_at.isoformat(),
        },
        "ml_analysis": ml_pred,
        "workflow": workflow,
    }


@router.get("/api/login/events")
def list_login_events(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.event_type == "intrusion")
        .order_by(SecurityEvent.detected_at.desc())
        .limit(50)
        .all()
    )
    return {
        "events": [
            {
                "id": r.id,
                "event_code": r.event_code,
                "user_identifier": r.user_identifier,
                "source_ip": r.source_ip,
                "severity": r.severity,
                "title": r.title,
                "status": r.status,
                "raw_payload": r.raw_payload_json,
                "ml_prediction": r.ml_prediction_json,
                "detected_at": r.detected_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/api/malware/analyze")
async def analyze_malware_static(
    request: Request,
    file: Optional[UploadFile] = File(default=None),
    filename: Optional[str] = Form(default=None),
    file_size_kb: Optional[int] = Form(default=None),
    is_signed: bool = Form(default=False),
    known_malicious_hash: bool = Form(default=False),
    static_strings_text: str = Form(default=""),
    run_agents: bool = Form(default=True),
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Strictly static metadata analysis. Uploaded bytes are hashed/inspected in memory and NEVER executed."""
    raw_bytes: bytes | None = None
    target_name = filename or "sample_artifact.bin"
    if file is not None:
        max_bytes = 2 * 1024 * 1024
        raw_bytes = await file.read(max_bytes + 1)
        if len(raw_bytes) > max_bytes:
            raise HTTPException(status_code=413, detail="Uploaded artifact exceeds 2 MB static inspection limit")
        if len(raw_bytes) == 0:
            raise HTTPException(status_code=400, detail="Uploaded artifact file is empty")
        target_name = file.filename or target_name

    ml_pred = ml_engine.predict_malware_static(
        filename=target_name,
        file_bytes=raw_bytes,
        file_size_kb=file_size_kb,
        is_signed=is_signed,
        known_malicious_hash=known_malicious_hash,
        static_strings_text=static_strings_text,
    )

    prob = float(ml_pred.get("probability", 0.5))
    sev = "critical" if prob >= 0.85 else ("high" if prob >= 0.6 else ("medium" if prob >= 0.4 else "low"))
    asset = db.query(Asset).filter(Asset.asset_code == "AST-EP-219").first()

    raw_payload = {
        "filename": target_name,
        "sha256": ml_pred["sha256"],
        "extension": ml_pred["extension"],
        "feature_values": ml_pred["feature_values"],
    }
    ev = SecurityEvent(
        event_code=f"EVT-{uuid.uuid4().hex[:8].upper()}",
        event_type="malware",
        source_ip=asset.ip_address if asset else "10.50.12.219",
        destination_ip="10.50.12.1",
        user_identifier=current_user.username,
        asset_id=asset.id if asset else None,
        severity=sev,
        title=f"Static Malware Analysis: {target_name}",
        raw_payload_json=raw_payload,
        ml_prediction_json=ml_pred,
        source_origin="real",
        event_hash=compute_event_hash(
            event_type="malware",
            source_ip=asset.ip_address if asset else "10.50.12.219",
            destination_ip="10.50.12.1",
            user_identifier=current_user.username,
            title=f"Static Malware Analysis: {target_name}",
            raw_payload=raw_payload,
        ),
        status="escalated" if ml_pred["prediction"] == "suspicious" else "resolved",
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)
    ml_engine.record_prediction(db, model_key="malware_rf", prediction_result=ml_pred, security_event_id=ev.id)

    workflow = None
    if run_agents and ml_pred["prediction"] == "suspicious":
        workflow = run_multi_agent_workflow(
            db,
            trigger_type="malware",
            payload=ev.raw_payload_json,
            ml_result=ml_pred,
            security_event_id=ev.id,
            asset_id=asset.id if asset else None,
            create_incident_if_missing=True,
        )

    record_audit_log(
        db,
        category="ml_analysis",
        action="malware_static_analyzed",
        resource_type="security_event",
        resource_id=ev.event_code,
        user=current_user,
        ip_address=request.client.host if request.client else "127.0.0.1",
        details={"filename": target_name, "sha256": ml_pred["sha256"], "prediction": ml_pred["prediction"]},
    )

    await ws_manager.broadcast(
        "malware_analyzed",
        {"event_code": ev.event_code, "filename": target_name, "prediction": ml_pred["prediction"]},
    )

    return {
        "event": {
            "id": ev.id,
            "event_code": ev.event_code,
            "severity": ev.severity,
            "detected_at": ev.detected_at.isoformat(),
        },
        "ml_analysis": ml_pred,
        "workflow": workflow,
    }
