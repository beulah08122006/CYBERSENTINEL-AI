import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from sqlalchemy.orm import Session
from app.ml.training.train_intrusion import train_intrusion_model
from app.ml.training.train_malware import train_malware_model
from app.ml.training.train_phishing import train_phishing_model
from app.models import (
    Dataset,
    DatasetVersion,
    ModelDriftEvent,
    ModelEvaluation,
    ModelRegistry,
    ModelTrainingRun,
)


def persist_model_evaluation_to_db(
    db: Session,
    *,
    model_key: str,
    metrics: dict,
    duration_ms: int = 0,
    notes: str = "Trained and evaluated on held-out split",
) -> None:
    now = datetime.now(timezone.utc)
    domain_map = {
        "phishing_rf": "phishing",
        "intrusion_if": "intrusion",
        "malware_rf": "malware",
    }
    domain = domain_map.get(model_key, "general")
    ds = db.query(Dataset).filter(Dataset.domain == domain).first()
    dv = (
        db.query(DatasetVersion)
        .filter(DatasetVersion.dataset_id == ds.id)
        .order_by(DatasetVersion.id.desc())
        .first()
        if ds
        else None
    )

    reg = db.query(ModelRegistry).filter(ModelRegistry.model_key == model_key).first()
    if not reg:
        reg = ModelRegistry(
            model_key=model_key,
            display_name=metrics.get("model_name", model_key),
            domain=domain,
            algorithm=metrics.get("algorithm", "Unknown"),
            current_version=metrics.get("version", "2.0.0"),
            artifact_path=f"app/ml/models/{model_key}.joblib",
            dataset_version_id=dv.id if dv else None,
            status="active",
            is_production=True,
            last_trained_at=now,
        )
        db.add(reg)
        db.flush()
    else:
        reg.algorithm = metrics.get("algorithm", reg.algorithm)
        reg.current_version = metrics.get("version", "2.0.0")
        reg.dataset_version_id = dv.id if dv else reg.dataset_version_id
        reg.status = "active"
        reg.last_trained_at = now

    run = ModelTrainingRun(
        run_code=f"RUN-{uuid.uuid4().hex[:8].upper()}",
        model_id=reg.id,
        dataset_version_id=dv.id if dv else None,
        algorithm=metrics.get("algorithm", "Unknown"),
        hyperparameters_json={"features": metrics.get("features", [])},
        train_rows=int(metrics.get("train_rows", 0)),
        test_rows=int(metrics.get("test_rows", 0)),
        status="completed",
        duration_ms=duration_ms,
        notes=notes,
        started_at=now,
        completed_at=now,
    )
    db.add(run)
    db.flush()

    db.add(
        ModelEvaluation(
            training_run_id=run.id,
            model_id=reg.id,
            accuracy=float(metrics.get("accuracy", 0.0)),
            precision_score=float(metrics.get("precision", 0.0)),
            recall_score=float(metrics.get("recall", 0.0)),
            f1_score=float(metrics.get("f1_score", 0.0)),
            roc_auc=metrics.get("roc_auc"),
            pr_auc=metrics.get("pr_auc"),
            false_positive_rate=metrics.get("false_positive_rate"),
            false_negative_rate=metrics.get("false_negative_rate"),
            brier_score=metrics.get("brier_score"),
            confusion_matrix_json=metrics.get("confusion_matrix", []),
            per_class_metrics_json=metrics.get("per_class_metrics", {}),
            cv_scores_json=metrics.get("cv_scores", {}),
            feature_importances_json=metrics.get("feature_importances", {}),
            evaluated_at=now,
        )
    )

    # Resolve open drift alerts upon successful retraining
    for drift in (
        db.query(ModelDriftEvent)
        .filter(ModelDriftEvent.model_id == reg.id, ModelDriftEvent.resolved_at.is_(None))
        .all()
    ):
        drift.resolved_at = now

    db.commit()


def train_all_models(use_existing_csv: bool = False, db: Optional[Session] = None) -> dict:
    t0 = time.perf_counter()
    phish = train_phishing_model(use_existing_csv=use_existing_csv)
    d1 = int((time.perf_counter() - t0) * 1000)

    t1 = time.perf_counter()
    intr = train_intrusion_model(use_existing_csv=use_existing_csv)
    d2 = int((time.perf_counter() - t1) * 1000)

    t2 = time.perf_counter()
    mal = train_malware_model(use_existing_csv=use_existing_csv)
    d3 = int((time.perf_counter() - t2) * 1000)

    summary = {"phishing": phish, "intrusion": intr, "malware": mal}
    models_dir = Path(__file__).resolve().parents[1] / "models"
    (models_dir / "model_registry.json").write_text(json.dumps(summary, indent=2))

    if db is not None:
        persist_model_evaluation_to_db(db, model_key="phishing_rf", metrics=phish, duration_ms=d1)
        persist_model_evaluation_to_db(db, model_key="intrusion_if", metrics=intr, duration_ms=d2)
        persist_model_evaluation_to_db(db, model_key="malware_rf", metrics=mal, duration_ms=d3)

    return summary


if __name__ == "__main__":
    print(json.dumps(train_all_models(), indent=2))
