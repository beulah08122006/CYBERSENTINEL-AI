import os
from pathlib import Path
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

TEST_P10_DB = Path(__file__).resolve().parent / "test_phase10.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_P10_DB}"

from app.database.base import Base  # noqa: E402
from app.database.seed import seed_database  # noqa: E402
from app.models import Incident  # noqa: E402
from app.reports.pdf_generator import generate_incident_pdf_report  # noqa: E402
from app.services.operations_service import (  # noqa: E402
    build_ioc_relationship_graph,
    compute_predictive_analytics,
    execute_threat_hunt,
    prioritize_asset_vulnerabilities,
    reconstruct_attack_chain,
)


@pytest.fixture(scope="module")
def p10_db():
    if TEST_P10_DB.exists():
        TEST_P10_DB.unlink()
    eng = create_engine(f"sqlite:///{TEST_P10_DB}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=eng)
    db = SessionLocal()
    seed_database(db)
    try:
        yield db
    finally:
        db.close()
        eng.dispose()
        if TEST_P10_DB.exists():
            TEST_P10_DB.unlink()


def test_threat_hunting_graph_and_attack_chain(p10_db):
    hunt = execute_threat_hunt(p10_db, indicator="185.220.101.44", hours_back=720)
    assert len(hunt["matched_events"]) >= 1
    assert len(hunt["matched_indicators"]) >= 1

    graph = build_ioc_relationship_graph(p10_db, incident_code="INC-001")
    assert len(graph["nodes"]) >= 3
    assert len(graph["edges"]) >= 2

    chain = reconstruct_attack_chain(p10_db, "INC-001")
    assert chain is not None
    assert chain["incident_code"] == "INC-001"
    assert len(chain["evidence"]) >= 1
    assert len(chain["timeline"]) >= 1


def test_predictive_estimates_and_vuln_prioritization(p10_db):
    pred = compute_predictive_analytics(p10_db)
    assert pred["is_estimate"] is True
    assert "NOT confirmed attacks" in pred["disclaimer"]
    assert len(pred["trends"]) >= 1

    vulns = prioritize_asset_vulnerabilities(p10_db)
    assert vulns["inventory_grounded"] is True
    matches = vulns["prioritized_vulnerabilities"]
    assert len(matches) >= 1
    # Verify Windows Outlook CVE only matched Windows asset AST-EP-104
    outlook_matches = [m for m in matches if m["cve_id"] == "CVE-2024-21413"]
    assert all("windows" in m["os_platform"].lower() for m in outlook_matches)


def test_enriched_pdf_report_generation(p10_db):
    inc1 = p10_db.query(Incident).filter(Incident.incident_code == "INC-001").first()
    inc3 = p10_db.query(Incident).filter(Incident.incident_code == "INC-003").first()
    for inc in (inc1, inc3):
        pdf_path = generate_incident_pdf_report(p10_db, inc)
        assert pdf_path.exists()
        assert pdf_path.read_bytes()[:4] == b"%PDF"
