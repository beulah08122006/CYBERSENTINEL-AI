import os
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Configure isolated test DB before importing app.main
TEST_DB_PATH = Path(__file__).resolve().parent / "test_cybersentinel.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH}"

from app.database.base import Base
from app.database.seed import seed_database
from app.database.session import get_db
from app.main import app
from app.ml.training.train_all import train_all_models

test_engine = create_engine(
    f"sqlite:///{TEST_DB_PATH}",
    connect_args={"check_same_thread": False},
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db


@pytest.fixture(scope="module", autouse=True)
def setup_test_environment():
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()
    Base.metadata.create_all(bind=test_engine)
    db = TestingSessionLocal()
    seed_database(db)
    db.close()

    # Train all 3 ML models so ML inference tests run against real Joblib artifacts
    train_all_models()
    from app.ml.services.ml_engine import ml_engine

    ml_engine.load_models()
    yield
    test_engine.dispose()
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()


@pytest.fixture(scope="module")
def client():
    return TestClient(app)


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_auth_and_rbac(client: TestClient):
    bad = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    assert bad.status_code == 401

    viewer_hdrs = _login(client, "viewer", "SentinelViewer!2026")
    # Viewer can read dashboard
    dash = client.get("/api/dashboard/stats", headers=viewer_hdrs)
    assert dash.status_code == 200
    assert dash.json()["kpis"]["total_security_events"] >= 7

    # Viewer cannot approve response actions
    deny = client.post("/api/responses/ACT-001/approve", json={"notes": "try"}, headers=viewer_hdrs)
    assert deny.status_code == 403


def test_all_three_ml_models_and_end_to_end_phishing_scenario(client: TestClient):
    analyst_hdrs = _login(client, "analyst", "SentinelAnalyst!2026")

    # 1. Phishing submission -> ML RF + 7-agent LangGraph orchestration -> Incident + pending actions
    phish_resp = client.post(
        "/api/phishing/analyze",
        headers=analyst_hdrs,
        json={
            "sender": "it-helpdesk@corp-verify-login99.com",
            "reply_to": "harvest@external-drop.xyz",
            "recipient": "cfo@corp.local",
            "subject": "URGENT: Verify Password & Wire Invoice Immediately!",
            "body": "Your account is suspended. Login immediately at http://corp-verify-login99.com/oauth?confirm=1",
            "source_ip": "185.220.101.44",
            "run_agents": True,
        },
    )
    assert phish_resp.status_code == 200, phish_resp.text
    pdata = phish_resp.json()
    assert pdata["ml_analysis"]["prediction"] == "phishing"
    assert pdata["ml_analysis"]["prediction_source"] == "ml_model"
    assert pdata["workflow"] is not None
    assert len(pdata["workflow"]["agent_traces"]) >= 7
    inc_code = pdata["workflow"]["incident"]["incident_code"]
    action_code = pdata["workflow"]["recommended_actions"][0]["action_code"]

    # 2. Intrusion Isolation Forest
    login_resp = client.post(
        "/api/login/analyze",
        headers=analyst_hdrs,
        json={
            "user_identifier": "svc-deploy",
            "source_ip": "91.132.147.88",
            "failed_login_freq": 22,
            "login_hour_deviation": 9.5,
            "ip_change_freq": 5,
            "device_change_freq": 3,
            "access_pattern_deviation": 0.92,
            "session_velocity_score": 8.4,
            "run_agents": False,
        },
    )
    assert login_resp.status_code == 200
    assert login_resp.json()["ml_analysis"]["prediction"] == "anomalous"

    # 3. Malware Static Random Forest (safe metadata only, never executes)
    mal_resp = client.post(
        "/api/malware/analyze",
        headers=analyst_hdrs,
        data={
            "filename": "invoice.pdf.exe",
            "file_size_kb": "640",
            "is_signed": "false",
            "known_malicious_hash": "true",
            "static_strings_text": "VirtualAlloc CreateRemoteThread powershell Invoke-Expression",
            "run_agents": "false",
        },
    )
    assert mal_resp.status_code == 200
    assert mal_resp.json()["ml_analysis"]["prediction"] == "suspicious"
    assert len(mal_resp.json()["ml_analysis"]["sha256"]) == 64

    # 4. Security Assistant context + agent delegation + persistence
    ask_resp = client.post(
        "/api/chat/ask",
        headers=analyst_hdrs,
        json={
            "content": f"Why was {inc_code} classified as critical?",
            "incident_code": inc_code,
            "delegate_agents": True,
        },
    )
    assert ask_resp.status_code == 200, ask_resp.text
    cdata = ask_resp.json()
    assert cdata["assistant_message"]["is_fallback"] is True
    assert cdata["assistant_message"]["structured_payload"] is not None
    assert len(cdata["delegated_agents"]) >= 6

    # 5. Human approval workflow + Audit log
    app_resp = client.post(
        f"/api/responses/{action_code}/approve",
        headers=analyst_hdrs,
        json={"notes": "Verified spear-phish; blocking domain"},
    )
    assert app_resp.status_code == 200
    assert app_resp.json()["status"] == "approved"

    # 6. PDF Report generation
    pdf_resp = client.get(f"/api/reports/{inc_code}/pdf", headers=analyst_hdrs)
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content[:4] == b"%PDF"


def test_remaining_soc_endpoints(client: TestClient):
    admin_hdrs = _login(client, "admin", "SentinelAdmin!2026")
    for path in [
        "/api/dashboard/threat-trends",
        "/api/dashboard/system-health",
        "/api/agents",
        "/api/agents/activity",
        "/api/login/events",
        "/api/intelligence/indicators",
        "/api/incidents",
        "/api/investigations",
        "/api/responses/pending",
        "/api/network/topology",
        "/api/network/events",
        "/api/alerts",
        "/api/analytics/overview",
        "/api/assets",
        "/api/audit-logs",
        "/api/reports",
        "/api/admin/health",
        "/api/admin/settings",
        "/api/admin/users",
        "/api/chat/sessions",
    ]:
        r = client.get(path, headers=admin_hdrs)
        assert r.status_code == 200, f"GET {path} failed: {r.text}"
