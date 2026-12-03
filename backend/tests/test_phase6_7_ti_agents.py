import os
from pathlib import Path
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

TEST_P67_DB = Path(__file__).resolve().parent / "test_phase67.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_P67_DB}"

from app.agents.tools import tool_correlate_internal_telemetry  # noqa: E402
from app.database.base import Base  # noqa: E402
from app.database.seed import seed_database  # noqa: E402
from app.ml.services.ml_engine import ml_engine  # noqa: E402
from app.models import (  # noqa: E402
    AgentFinding,
    AgentTask,
    IntelligenceSyncLog,
    InvestigationMemory,
    User,
)
from app.services.threat_intel import threat_intel_hub  # noqa: E402
from app.workflows.orchestrator import run_multi_agent_workflow  # noqa: E402


@pytest.fixture(scope="module")
def p67_db():
    if TEST_P67_DB.exists():
        TEST_P67_DB.unlink()
    eng = create_engine(f"sqlite:///{TEST_P67_DB}", connect_args={"check_same_thread": False})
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
        if TEST_P67_DB.exists():
            TEST_P67_DB.unlink()


def test_threat_intel_lookup_and_honest_insufficient_evidence(p67_db):
    # Known seeded IOC -> returns simulated_intel cleanly without external calls
    known = threat_intel_hub.lookup_indicator(p67_db, ioc_type="ip", value="185.220.101.44", query_external=False)
    assert known["primary_source_type"] == "simulated_intel"
    assert known["confidence_category"] in {"medium", "high"}
    assert len(known["local_records"]) >= 1

    # Unknown IOC -> must return insufficient_evidence, never fabricate
    unknown = threat_intel_hub.lookup_indicator(p67_db, ioc_type="ip", value="198.51.100.250", query_external=False)
    assert unknown["verdict"] == "insufficient_evidence"
    assert unknown["confidence_category"] == "insufficient_evidence"

    # Unconfigured keyed provider sync logs skipped cleanly
    sync_res = threat_intel_hub.sync_provider_feed(p67_db, "virustotal")
    assert sync_res["status"] == "unconfigured"
    assert p67_db.query(IntelligenceSyncLog).count() >= 1


def test_selective_langgraph_agent_routing_and_persistence(p67_db):
    analyst = p67_db.query(User).filter(User.username == "analyst").first()

    # 1. Intrusion trigger must NOT invoke phishing_agent
    intr_res = run_multi_agent_workflow(
        p67_db,
        trigger_type="intrusion",
        payload={
            "user_identifier": "svc-backup",
            "source_ip": "91.132.147.88",
            "failed_login_freq": 18,
            "title": "Brute Force Surge",
        },
        ml_result={"prediction": "anomalous", "anomaly_score": 0.88, "risk_score": 88.0},
        create_incident_if_missing=True,
        actor_user_id=analyst.id,
    )
    intr_agents = [t["agent_name"] for t in intr_res["agent_traces"]]
    assert "phishing_agent" not in intr_agents
    assert "detection_agent" in intr_agents
    assert "threat_intel_agent" in intr_agents
    assert "risk_assessment_agent" in intr_agents
    assert intr_res["investigation_plan"]["selected_agents"]
    assert intr_res["risk_output"]["risk_breakdown"]["methodology"]

    # 2. Phishing trigger MUST invoke phishing_agent + persist AgentTask + EVD-* findings + MITRE
    phish_res = run_multi_agent_workflow(
        p67_db,
        trigger_type="phishing",
        payload={
            "sender": "help@micr0soft-sso-verify.com",
            "reply_to": "drop@external.ru",
            "subject": "URGENT Password Reset!",
            "email_body": "Confirm at http://micr0soft-sso-verify.com/oauth",
            "source_ip": "185.220.101.44",
        },
        create_incident_if_missing=True,
        actor_user_id=analyst.id,
    )
    phish_agents = [t["agent_name"] for t in phish_res["agent_traces"]]
    assert "phishing_agent" in phish_agents
    assert phish_res["incident"]["mitre_techniques"]
    assert p67_db.query(AgentTask).filter(AgentTask.workflow_run_id == phish_res["workflow_run_id"]).count() >= 5
    evd_findings = p67_db.query(AgentFinding).filter(AgentFinding.evidence_id.isnot(None)).all()
    assert any(f.evidence_id.startswith("EVD-") for f in evd_findings)


def test_investigation_memory_user_isolation(p67_db):
    analyst = p67_db.query(User).filter(User.username == "analyst").first()
    admin = p67_db.query(User).filter(User.username == "admin").first()

    p67_db.add(
        InvestigationMemory(
            user_id=analyst.id,
            scope="private",
            indicator_value="203.0.113.199",
            summary="Private analyst note for 203.0.113.199",
            evidence_refs_json=[],
        )
    )
    p67_db.commit()

    # Admin must NOT see analyst's private memory
    admin_view = tool_correlate_internal_telemetry(
        p67_db, ips=["203.0.113.199"], domains=[], hashes=[], actor_user_id=admin.id
    )
    assert len(admin_view["memory_hits"]) == 0

    # Analyst DOES see their own private memory
    analyst_view = tool_correlate_internal_telemetry(
        p67_db, ips=["203.0.113.199"], domains=[], hashes=[], actor_user_id=analyst.id
    )
    assert len(analyst_view["memory_hits"]) == 1


def test_insufficient_evidence_skips_response_agent(p67_db):
    res = run_multi_agent_workflow(
        p67_db,
        trigger_type="general",
        payload={"title": "Empty check with zero observables"},
        create_incident_if_missing=False,
    )
    agents_ran = [t["agent_name"] for t in res["agent_traces"]]
    assert "response_agent" not in agents_ran
    assert res["risk_output"]["confidence_category"] == "insufficient_evidence"
