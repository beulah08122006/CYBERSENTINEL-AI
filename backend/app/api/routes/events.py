from typing import Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.core.websocket import ws_manager
from app.database.session import get_db
from app.models import SecurityEvent, User
from app.security.auth import get_current_user, require_roles
from app.services.event_service import ingest_security_event
from app.workflows.orchestrator import run_multi_agent_workflow

router = APIRouter(prefix="/api/events", tags=["Security Event Ingestion"])


class EventIngestRequest(BaseModel):
    event_type: str = Field(pattern="^(phishing|intrusion|malware|network|policy)$")
    title: str = Field(min_length=3, max_length=255)
    source_ip: str = Field(default="", max_length=64)
    destination_ip: str = Field(default="", max_length=64)
    user_identifier: str = Field(default="", max_length=128)
    asset_code: Optional[str] = Field(default=None, max_length=32)
    severity: Optional[str] = Field(default=None, pattern="^(critical|high|medium|low)$")
    source_origin: str = Field(default="real", pattern="^(real|imported|test|demo)$")
    raw_payload: dict[str, Any] = Field(default_factory=dict)
    allow_duplicate: bool = False
    run_agents: bool = False


class EventImportRequest(BaseModel):
    source_origin: str = Field(default="imported", pattern="^(imported|test|demo)$")
    events: list[EventIngestRequest] = Field(min_length=1, max_length=200)


class TestEventTriggerRequest(BaseModel):
    scenario: str = Field(default="phishing_lure", pattern="^(phishing_lure|ssh_bruteforce|suspicious_binary|c2_beacon)$")
    run_agents: bool = True


TEST_SCENARIOS: dict[str, dict[str, Any]] = {
    "phishing_lure": {
        "event_type": "phishing",
        "title": "[TEST] Spear-Phishing Credential Harvest Submission",
        "source_ip": "185.220.101.44",
        "destination_ip": "10.10.1.10",
        "user_identifier": "finance-ap@corp.local",
        "asset_code": "AST-GW-01",
        "source_origin": "test",
        "raw_payload": {
            "sender": "it-verify@corp-auth-reset99.com",
            "reply_to": "drop@external-relay.ru",
            "recipient": "finance-ap@corp.local",
            "subject": "URGENT: Verify Password & Invoice Wire Immediately!",
            "email_body": "Your session is suspended. Confirm at http://corp-auth-reset99.com/oauth?confirm=1",
            "urls": ["http://corp-auth-reset99.com/oauth?confirm=1"],
            "test_scenario": True,
        },
    },
    "ssh_bruteforce": {
        "event_type": "intrusion",
        "title": "[TEST] Off-Hours Privileged Account Brute-Force Burst",
        "source_ip": "91.132.147.88",
        "destination_ip": "10.20.4.15",
        "user_identifier": "svc-backup",
        "asset_code": "AST-SRV-01",
        "source_origin": "test",
        "raw_payload": {
            "failed_login_freq": 24,
            "login_hour_deviation": 9.2,
            "ip_change_freq": 5,
            "device_change_freq": 3,
            "access_pattern_deviation": 0.91,
            "session_velocity_score": 8.6,
            "test_scenario": True,
        },
    },
    "suspicious_binary": {
        "event_type": "malware",
        "title": "[TEST] Unsigned High-Entropy Loader Staged on CI Runner",
        "source_ip": "10.50.12.219",
        "destination_ip": "10.50.12.1",
        "user_identifier": "ci-service",
        "asset_code": "AST-EP-219",
        "source_origin": "test",
        "raw_payload": {
            "filename": "patch_update.pdf.exe",
            "file_size_kb": 620,
            "is_signed": False,
            "known_malicious_hash": False,
            "static_strings_text": "VirtualAlloc CreateRemoteThread powershell Invoke-Expression",
            "test_scenario": True,
        },
    },
    "c2_beacon": {
        "event_type": "network",
        "title": "[TEST] Periodic Outbound HTTPS Beacon on Non-Standard Port",
        "source_ip": "10.30.18.104",
        "destination_ip": "198.51.100.77",
        "user_identifier": "r.keller@corp.local",
        "asset_code": "AST-EP-104",
        "severity": "high",
        "source_origin": "test",
        "raw_payload": {"protocol": "HTTPS", "port": 8443, "bytes_out": 512000, "test_scenario": True},
    },
}


@router.get("")
def list_events(
    source_origin: Optional[str] = None,
    event_type: Optional[str] = None,
    limit: int = 50,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(SecurityEvent)
    if source_origin:
        q = q.filter(SecurityEvent.source_origin == source_origin)
    if event_type:
        q = q.filter(SecurityEvent.event_type == event_type)
    rows = q.order_by(SecurityEvent.detected_at.desc()).limit(min(limit, 200)).all()
    return {
        "events": [
            {
                "id": r.id,
                "event_code": r.event_code,
                "event_type": r.event_type,
                "source_origin": r.source_origin,
                "source_ip": r.source_ip,
                "destination_ip": r.destination_ip,
                "user_identifier": r.user_identifier,
                "severity": r.severity,
                "title": r.title,
                "status": r.status,
                "event_hash": r.event_hash,
                "ml_prediction": r.ml_prediction_json,
                "detected_at": r.detected_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/ingest")
async def ingest_single_event(
    req: EventIngestRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    client_ip = request.client.host if request.client else "127.0.0.1"
    res = ingest_security_event(
        db,
        event_type=req.event_type,
        title=req.title,
        source_ip=req.source_ip,
        destination_ip=req.destination_ip,
        user_identifier=req.user_identifier,
        asset_code=req.asset_code,
        severity=req.severity,
        source_origin=req.source_origin,
        raw_payload=req.raw_payload,
        allow_duplicate=req.allow_duplicate,
        actor=current_user,
        client_ip=client_ip,
    )

    workflow = None
    orm_ev = res.pop("_orm_event", None)
    asset_id = res.pop("_asset_id", None)
    if req.run_agents and not res["duplicate"] and orm_ev is not None:
        wf_trigger = req.event_type if req.event_type in {"phishing", "intrusion", "malware"} else "general"
        workflow = run_multi_agent_workflow(
            db,
            trigger_type=wf_trigger,
            payload=orm_ev.raw_payload_json,
            ml_result=res.get("ml_prediction") or {},
            security_event_id=orm_ev.id,
            asset_id=asset_id,
            create_incident_if_missing=(res.get("correlated_incident") is None),
        )

    await ws_manager.broadcast(
        "security_event_ingested",
        {
            "event": res["event"],
            "duplicate": res["duplicate"],
            "correlated_incident": res.get("correlated_incident"),
            "workflow_incident": workflow.get("incident") if workflow else None,
        },
    )
    return {**res, "workflow": workflow}


@router.post("/import")
async def import_batch_events(
    req: EventImportRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    client_ip = request.client.host if request.client else "127.0.0.1"
    ingested = 0
    duplicates = 0
    results = []
    for item in req.events:
        res = ingest_security_event(
            db,
            event_type=item.event_type,
            title=item.title,
            source_ip=item.source_ip,
            destination_ip=item.destination_ip,
            user_identifier=item.user_identifier,
            asset_code=item.asset_code,
            severity=item.severity,
            source_origin=req.source_origin,
            raw_payload=item.raw_payload,
            allow_duplicate=item.allow_duplicate,
            actor=current_user,
            client_ip=client_ip,
        )
        res.pop("_orm_event", None)
        res.pop("_asset_id", None)
        if res["duplicate"]:
            duplicates += 1
        else:
            ingested += 1
        results.append(res["event"])

    await ws_manager.broadcast(
        "security_events_imported",
        {"ingested": ingested, "duplicates": duplicates, "source_origin": req.source_origin},
    )
    return {"ingested": ingested, "duplicates": duplicates, "events": results}


@router.post("/test-trigger")
async def trigger_approved_test_event(
    req: TestEventTriggerRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    spec = TEST_SCENARIOS.get(req.scenario)
    if not spec:
        raise HTTPException(status_code=400, detail="Unknown test scenario")

    client_ip = request.client.host if request.client else "127.0.0.1"
    res = ingest_security_event(
        db,
        event_type=spec["event_type"],
        title=spec["title"],
        source_ip=spec["source_ip"],
        destination_ip=spec["destination_ip"],
        user_identifier=spec["user_identifier"],
        asset_code=spec["asset_code"],
        severity=spec.get("severity"),
        source_origin="test",
        raw_payload=spec["raw_payload"],
        allow_duplicate=True,
        actor=current_user,
        client_ip=client_ip,
    )
    orm_ev = res.pop("_orm_event", None)
    asset_id = res.pop("_asset_id", None)
    workflow = None
    if req.run_agents and orm_ev is not None:
        wf_trigger = spec["event_type"] if spec["event_type"] in {"phishing", "intrusion", "malware"} else "general"
        workflow = run_multi_agent_workflow(
            db,
            trigger_type=wf_trigger,
            payload=orm_ev.raw_payload_json,
            ml_result=res.get("ml_prediction") or {},
            security_event_id=orm_ev.id,
            asset_id=asset_id,
            create_incident_if_missing=True,
        )

    await ws_manager.broadcast(
        "security_event_ingested",
        {
            "event": res["event"],
            "duplicate": False,
            "workflow_incident": workflow.get("incident") if workflow else None,
        },
    )
    return {**res, "workflow": workflow}
