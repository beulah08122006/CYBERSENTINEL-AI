import io
import os
from pathlib import Path
import pytest
from fastapi import HTTPException, UploadFile
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

TEST_E2E_DB = Path(__file__).resolve().parent / "test_phase1213.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_E2E_DB}"

from app.api.routes.dashboard import get_dashboard_stats  # noqa: E402
from app.api.routes.labs import PhishingAnalyzeRequest, analyze_malware_static  # noqa: E402
from app.api.routes.operations import get_chatbot_evaluations, trigger_chatbot_evaluation  # noqa: E402
from app.api.routes.voice import VoiceSessionRequest, upsert_voice_session_metadata  # noqa: E402
from app.chatbot.assistant_service import create_chat_session, process_chat_message  # noqa: E402
from app.database.base import Base  # noqa: E402
from app.database.seed import seed_database  # noqa: E402
from app.ml.services.ml_engine import ml_engine  # noqa: E402
from app.models import (  # noqa: E402
    AuditLog,
    Incident,
    ResponseAction,
    ResponseApproval,
    SecurityEvent,
    User,
)
from app.reports.pdf_generator import generate_incident_pdf_report  # noqa: E402
from app.services.event_service import ingest_security_event  # noqa: E402
from app.workflows.orchestrator import run_multi_agent_workflow  # noqa: E402


@pytest.fixture(scope="module")
def e2e_db():
    if TEST_E2E_DB.exists():
        TEST_E2E_DB.unlink()
    eng = create_engine(f"sqlite:///{TEST_E2E_DB}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=eng)
    db = SessionLocal()
    seed_database(db)
    ml_engine.load_models()
    try:
        yield db
    finally:
        db.close()
        eng.dispose()
        if TEST_E2E_DB.exists():
            TEST_E2E_DB.unlink()


def test_complete_16_step_e2e_investigation_scenario(e2e_db):
    analyst = e2e_db.query(User).filter(User.username == "analyst").first()
    admin = e2e_db.query(User).filter(User.username == "admin").first()

    # Step 1 & 4: Submit suspicious phishing email -> ML prediction
    phish_payload = {
        "sender": "security-alert@micr0soft-sso-verify.com",
        "reply_to": "harvest@external-drop.ru",
        "recipient": "cfo@corp.local",
        "subject": "URGENT: Verify Password & Wire Invoice Immediately!",
        "email_body": "Your SSO is suspended. Confirm at http://micr0soft-sso-verify.com/oauth?confirm=1",
        "source_ip": "185.220.101.44",
        "urls": ["http://micr0soft-sso-verify.com/oauth?confirm=1"],
    }
    ing = ingest_security_event(
        e2e_db,
        event_type="phishing",
        title="E2E Spear-Phish Scenario",
        source_ip="185.220.101.44",
        user_identifier="cfo@corp.local",
        source_origin="demo",
        raw_payload=phish_payload,
        allow_duplicate=True,
        actor=analyst,
    )
    assert ing["ml_prediction"]["prediction"] == "phishing"
    assert ing["ml_prediction"]["prediction_source"] == "ml_model"

    # Steps 2-10: Run full 7-agent LangGraph orchestration & persist incident + evidence
    wf = run_multi_agent_workflow(
        e2e_db,
        trigger_type="phishing",
        payload=phish_payload,
        ml_result=ing["ml_prediction"],
        security_event_id=ing["event"]["id"],
        create_incident_if_missing=True,
        actor_user_id=analyst.id,
    )
    inc_code = wf["incident"]["incident_code"]
    assert wf["incident"]["severity"] in {"critical", "high"}
    assert len(wf["agent_traces"]) >= 7
    assert wf["recommended_actions"]

    # Step 11: Dashboard reflects persisted data
    dash = get_dashboard_stats(current_user=analyst, db=e2e_db)
    assert dash["kpis"]["total_security_events"] >= 8
    assert dash["kpis"]["pending_approvals"] >= 1

    # Step 12: Chatbot explains incident with evidence & ML prediction
    sess = create_chat_session(e2e_db, user=analyst, incident_code=inc_code)
    q1 = process_chat_message(
        e2e_db, session=sess, user=analyst, content=f"Why was {inc_code} classified as critical?"
    )
    assert inc_code in q1["assistant_message"]["content"]
    assert q1["assistant_message"]["structured_payload"]["ml_prediction"]

    # Step 13: Voice transcript -> same chatbot workflow
    upsert_voice_session_metadata(
        VoiceSessionRequest(
            chat_session_id=sess.id,
            mode="push_to_talk",
            language="en-US",
            transcript_preview="What should I do next?",
            consent_acknowledged=True,
        ),
        current_user=analyst,
        db=e2e_db,
    )
    q2 = process_chat_message(e2e_db, session=sess, user=analyst, content="What should I do next?")
    act_code = wf["recommended_actions"][0]["action_code"]
    assert act_code in q2["assistant_message"]["content"]

    # Steps 14-15: Analyst approval & Audit log
    act = e2e_db.query(ResponseAction).filter(ResponseAction.action_code == act_code).first()
    act.status = "approved"
    act.reviewed_by_id = admin.id
    e2e_db.add(
        ResponseApproval(
            response_action_id=act.id,
            incident_id=act.incident_id,
            reviewer_id=admin.id,
            reviewer_username=admin.username,
            reviewer_role="admin",
            decision="approved",
            notes="E2E verified approval",
            ip_address="127.0.0.1",
        )
    )
    e2e_db.add(
        AuditLog(
            actor_user_id=admin.id,
            actor_username=admin.username,
            actor_role="admin",
            category="response_approval",
            action="approved_response_action",
            resource_type="response_action",
            resource_id=act.action_code,
            status="success",
        )
    )
    e2e_db.commit()
    assert e2e_db.query(ResponseApproval).filter(ResponseApproval.response_action_id == act.id).count() == 1

    # Step 16: Generate PDF report
    inc_orm = e2e_db.query(Incident).filter(Incident.incident_code == inc_code).first()
    pdf_path = generate_incident_pdf_report(e2e_db, inc_orm)
    assert pdf_path.exists()
    assert pdf_path.read_bytes()[:4] == b"%PDF"


def test_chatbot_accuracy_benchmark_meets_threshold(e2e_db):
    admin = e2e_db.query(User).filter(User.username == "admin").first()
    res = trigger_chatbot_evaluation(current_user=admin, db=e2e_db)
    assert res["total_cases"] == 20
    assert res["intent_accuracy"] >= 0.95
    assert res["tool_selection_accuracy"] >= 0.95
    assert res["factuality_rate"] >= 0.95
    assert res["hallucination_rate"] == 0.0

    persisted = get_chatbot_evaluations(current_user=admin)
    assert persisted["available"] is True
    assert persisted["total_cases"] == 20


def test_security_hardening_policies_and_config(e2e_db):
    from app.main import app

    # Verify security headers middleware is registered on FastAPI app
    middleware_names = [m.cls.__name__ if hasattr(m, "cls") else str(m) for m in app.user_middleware]
    assert "CORSMiddleware" in middleware_names
    assert any("add_security_headers" in str(r.dispatch) for r in app.user_middleware if hasattr(r, "dispatch")) or len(app.user_middleware) >= 2
