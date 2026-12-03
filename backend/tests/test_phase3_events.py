import os
from pathlib import Path
import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

TEST_P3_DB = Path(__file__).resolve().parent / "test_phase3.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_P3_DB}"

from app.database.base import Base  # noqa: E402
from app.database.seed import seed_database  # noqa: E402
from app.models import AuditLog, InvestigationLog, SecurityEvent, User  # noqa: E402
from app.security.auth import create_access_token, decode_access_token  # noqa: E402
from app.services.event_service import ingest_security_event  # noqa: E402


@pytest.fixture(scope="module")
def p3_db():
    if TEST_P3_DB.exists():
        TEST_P3_DB.unlink()
    eng = create_engine(f"sqlite:///{TEST_P3_DB}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=eng)
    db = SessionLocal()
    seed_database(db)
    try:
        yield db
    finally:
        db.close()
        eng.dispose()
        if TEST_P3_DB.exists():
            TEST_P3_DB.unlink()


def test_event_ingestion_deduplication_and_provenance(p3_db):
    analyst = p3_db.query(User).filter(User.username == "analyst").first()

    first = ingest_security_event(
        p3_db,
        event_type="network",
        title="Suspicious Outbound Beacon on Port 8443",
        source_ip="10.30.18.104",
        destination_ip="198.51.100.99",
        user_identifier="r.keller@corp.local",
        asset_code="AST-EP-104",
        severity="high",
        source_origin="real",
        raw_payload={"port": 8443, "protocol": "HTTPS"},
        actor=analyst,
    )
    assert first["duplicate"] is False
    assert first["event"]["source_origin"] == "real"
    assert first["correlated_incident"] is not None
    assert first["correlated_incident"]["incident_code"] == "INC-001"

    # Identical payload within 15 minutes must be deduplicated
    second = ingest_security_event(
        p3_db,
        event_type="network",
        title="Suspicious Outbound Beacon on Port 8443",
        source_ip="10.30.18.104",
        destination_ip="198.51.100.99",
        user_identifier="r.keller@corp.local",
        asset_code="AST-EP-104",
        severity="high",
        source_origin="real",
        raw_payload={"port": 8443, "protocol": "HTTPS"},
        actor=analyst,
    )
    assert second["duplicate"] is True
    assert second["event"]["event_code"] == first["event"]["event_code"]

    # Correlation log and audit log persisted
    corr_logs = (
        p3_db.query(InvestigationLog)
        .filter(InvestigationLog.entry_type == "correlation", InvestigationLog.title.contains(first["event"]["event_code"]))
        .count()
    )
    assert corr_logs == 1
    assert (
        p3_db.query(AuditLog)
        .filter(AuditLog.action == "security_event_ingested", AuditLog.resource_id == first["event"]["event_code"])
        .count()
        == 1
    )


def test_ml_auto_classification_on_ingested_event(p3_db):
    analyst = p3_db.query(User).filter(User.username == "analyst").first()
    res = ingest_security_event(
        p3_db,
        event_type="intrusion",
        title="Imported Auth Failure Burst",
        source_ip="203.0.113.88",
        user_identifier="svc-ci",
        source_origin="imported",
        raw_payload={
            "failed_login_freq": 25,
            "login_hour_deviation": 9.0,
            "ip_change_freq": 5,
            "device_change_freq": 3,
            "access_pattern_deviation": 0.9,
            "session_velocity_score": 8.0,
        },
        actor=analyst,
    )
    assert res["duplicate"] is False
    assert res["event"]["source_origin"] == "imported"
    assert res["ml_prediction"] is not None
    assert res["ml_prediction"]["prediction"] == "anomalous"
    assert p3_db.query(SecurityEvent).filter(SecurityEvent.event_code == res["event"]["event_code"]).first() is not None


def test_websocket_token_validation_helper():
    token = create_access_token({"sub": "analyst", "uid": 2, "role": "analyst"})
    decoded = decode_access_token(token)
    assert decoded["sub"] == "analyst"

    with pytest.raises(HTTPException) as exc:
        decode_access_token("invalid.jwt.token")
    assert exc.value.status_code == 401
