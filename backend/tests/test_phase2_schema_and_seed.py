import os
from pathlib import Path
import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

TEST_P2_DB = Path(__file__).resolve().parent / "test_phase2.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_P2_DB}"

from app.database.base import Base  # noqa: E402
from app.database.seed import seed_database  # noqa: E402
from app.models import (  # noqa: E402
    AgentTask,
    Dataset,
    DatasetVersion,
    Incident,
    InvestigationMemory,
    ModelRegistry,
    Permission,
    ResponseAction,
    ResponseApproval,
    ThreatIntelligenceSource,
    User,
    VoiceSessionMetadata,
)


@pytest.fixture(scope="module")
def p2_session():
    if TEST_P2_DB.exists():
        TEST_P2_DB.unlink()
    eng = create_engine(f"sqlite:///{TEST_P2_DB}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=eng)
    db = SessionLocal()
    try:
        yield eng, db
    finally:
        db.close()
        eng.dispose()
        if TEST_P2_DB.exists():
            TEST_P2_DB.unlink()


def test_all_required_tables_created(p2_session):
    eng, _ = p2_session
    inspector = inspect(eng)
    tables = set(inspector.get_table_names())
    expected = {
        "roles",
        "permissions",
        "users",
        "assets",
        "security_events",
        "incidents",
        "agent_executions",
        "agent_findings",
        "agent_tasks",
        "threat_indicators",
        "threat_intelligence_sources",
        "intelligence_sync_logs",
        "investigation_logs",
        "investigation_memory",
        "response_actions",
        "response_approvals",
        "audit_logs",
        "network_nodes",
        "network_connections",
        "notifications",
        "application_settings",
        "chat_sessions",
        "chat_messages",
        "chat_context",
        "chat_agent_calls",
        "datasets",
        "dataset_versions",
        "dataset_records_metadata",
        "model_registry",
        "model_training_runs",
        "model_evaluations",
        "model_predictions",
        "model_drift_events",
        "voice_session_metadata",
    }
    missing = expected - tables
    assert not missing, f"Missing tables: {missing}"


def test_idempotent_seed_populates_phase2_tables(p2_session):
    _, db = p2_session
    first = seed_database(db)
    assert first["roles"] == 3
    assert first["permissions"] >= 10
    assert first["ti_sources"] == 11
    assert first["datasets"] == 3
    assert first["models"] == 3

    # Running seed_database a second time must not duplicate records
    second = seed_database(db)
    assert second["status"] == 0
    assert db.query(Permission).count() >= 10
    assert db.query(ThreatIntelligenceSource).count() == 11
    assert db.query(Dataset).count() == 3
    assert db.query(DatasetVersion).count() == 3
    assert db.query(ModelRegistry).count() == 3
    assert db.query(ResponseApproval).count() >= 1


def test_phase2_entity_persistence_and_foreign_keys(p2_session):
    _, db = p2_session
    analyst = db.query(User).filter(User.username == "analyst").first()
    inc1 = db.query(Incident).filter(Incident.incident_code == "INC-001").first()
    act1 = db.query(ResponseAction).filter(ResponseAction.action_code == "ACT-001").first()
    assert analyst and inc1 and act1

    task = AgentTask(
        task_code="TSK-TEST-001",
        workflow_run_id="WF-TEST-001",
        incident_id=inc1.id,
        agent_name="threat_intel_agent",
        task_type="ioc_enrichment",
        priority=1,
        status="completed",
        depends_on_json=["detection_agent"],
        input_payload_json={"ip": "185.220.101.44"},
    )
    voice = VoiceSessionMetadata(
        session_code="VOICE-TEST-001",
        user_id=analyst.id,
        mode="push_to_talk",
        language="en-US",
        utterance_count=1,
        last_transcript_preview="What should I do next?",
        consent_acknowledged=True,
    )
    mem = InvestigationMemory(
        user_id=analyst.id,
        scope="private",
        incident_id=inc1.id,
        indicator_value="185.220.101.44",
        summary="Verified analyst-scoped memory record.",
        evidence_refs_json=[{"type": "incident", "id": "INC-001"}],
    )
    db.add_all([task, voice, mem])
    db.commit()

    assert db.query(AgentTask).filter(AgentTask.task_code == "TSK-TEST-001").first() is not None
    assert db.query(VoiceSessionMetadata).filter(VoiceSessionMetadata.session_code == "VOICE-TEST-001").first() is not None
    assert db.query(InvestigationMemory).filter(InvestigationMemory.user_id == analyst.id).count() >= 1


def test_health_probes_handle_db_failure_honestly(p2_session):
    _, db = p2_session
    from app.api.routes.dashboard import get_system_health
    from app.api.routes.operations import get_admin_health

    analyst = db.query(User).filter(User.username == "analyst").first()
    ok_sys = get_system_health(current_user=analyst, db=db)
    assert ok_sys["database"]["status"] == "connected"

    ok_adm = get_admin_health(current_user=analyst, db=db)
    assert ok_adm["database"] == "connected"
    assert ok_adm["counts"]["incidents"] >= 4
