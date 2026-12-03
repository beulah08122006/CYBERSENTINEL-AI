import io
import os
from pathlib import Path
import pandas as pd
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

TEST_P45_DB = Path(__file__).resolve().parent / "test_phase45.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_P45_DB}"

from app.database.base import Base  # noqa: E402
from app.database.seed import seed_database  # noqa: E402
from app.ml.services.ml_engine import ml_engine  # noqa: E402
from app.ml.training.train_all import train_all_models  # noqa: E402
from app.models import DatasetVersion, ModelDriftEvent, ModelEvaluation, ModelRegistry, ModelTrainingRun, User  # noqa: E402
from app.services.dataset_service import ingest_dataset_csv, validate_and_clean_dataframe  # noqa: E402


@pytest.fixture(scope="module")
def p45_db():
    if TEST_P45_DB.exists():
        TEST_P45_DB.unlink()
    eng = create_engine(f"sqlite:///{TEST_P45_DB}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=eng)
    db = SessionLocal()
    seed_database(db)
    try:
        yield db
    finally:
        db.close()
        eng.dispose()
        if TEST_P45_DB.exists():
            TEST_P45_DB.unlink()


def test_dataset_validation_rejects_bad_schema():
    bad_df = pd.DataFrame({"url_length": [10, 20], "label": [0, 1]})
    audit = validate_and_clean_dataframe(bad_df, domain="phishing")
    assert audit["valid"] is False
    assert audit["quality_status"] == "failed"
    assert audit["errors"]


def test_dataset_ingestion_dedup_impute_and_lineage(p45_db):
    analyst = p45_db.query(User).filter(User.username == "analyst").first()
    # Read current phishing dataset and inject 2 duplicates + 1 missing value + string labels
    ds_path = Path(__file__).resolve().parents[1] / "app" / "ml" / "datasets" / "phishing_dataset.csv"
    base_df = pd.read_csv(ds_path).head(60).copy()
    base_df["label"] = base_df["label"].map({0: "legitimate", 1: "phishing"})
    base_df.loc[0, "url_length"] = None
    with_dups = pd.concat([base_df, base_df.iloc[[1, 2]]], ignore_index=True)

    buf = io.BytesIO()
    with_dups.to_csv(buf, index=False)

    res = ingest_dataset_csv(
        p45_db,
        dataset_code="DS-PHISH-TEST",
        name="Test Phish Corpus",
        domain="phishing",
        source_name="Unit Test Corpus",
        license_info="MIT",
        description="Test ingestion",
        csv_bytes=buf.getvalue(),
        version_tag="1.1.0-test",
        actor=analyst,
    )
    assert res["ok"] is True
    assert res["missing_values_count"] >= 1
    assert res["duplicate_count"] >= 2
    assert res["quality_status"] == "warnings"
    assert len(res["checksum"]) == 64

    reg = p45_db.query(ModelRegistry).filter(ModelRegistry.model_key == "phishing_rf").first()
    assert reg.status == "needs_retraining"
    assert p45_db.query(DatasetVersion).filter(DatasetVersion.version_tag == "1.1.0-test").first() is not None


def test_ml_training_evaluation_and_drift_detection(p45_db):
    # Restore full realistic dataset & train all 3 models with DB persistence
    summary = train_all_models(use_existing_csv=False, db=p45_db)
    ml_engine.load_models()

    for key in ("phishing", "intrusion", "malware"):
        m = summary[key]
        assert 0.5 <= m["f1_score"] <= 1.0
        assert m["roc_auc"] is not None
        assert m["pr_auc"] is not None
        assert "false_positive_rate" in m
        assert "false_negative_rate" in m
        assert "brier_score" in m
        assert "per_class_metrics" in m
        assert "cv_scores" in m
        assert len(m["algorithm_comparison"]) >= 2

    assert p45_db.query(ModelTrainingRun).count() >= 3
    assert p45_db.query(ModelEvaluation).count() >= 3

    # Record extreme out-of-distribution predictions to trigger drift detection
    for _ in range(12):
        ml_engine.record_prediction(
            p45_db,
            model_key="phishing_rf",
            prediction_result={
                "prediction": "phishing",
                "probability": 0.52,  # low-confidence borderline
                "prediction_source": "ml_model",
                "feature_values": {"url_length": 950, "url_special_char_count": 90},
            },
        )
    drift = ml_engine.check_model_drift(p45_db, "phishing_rf")
    assert drift["requires_retraining"] is True
    assert drift["max_feature_z_score"] > 2.5
    assert p45_db.query(ModelDriftEvent).filter(ModelDriftEvent.resolved_at.is_(None)).count() >= 1


def test_vulnerability_kb_endpoint_direct(p45_db):
    from app.api.routes.datasets import get_vulnerability_kb

    analyst = p45_db.query(User).filter(User.username == "analyst").first()
    kb = get_vulnerability_kb(current_user=analyst)
    assert len(kb["mitre_attack"]) >= 5
    assert len(kb["cisa_kev_catalog"]) >= 3
