import time
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.database.session import get_db
from app.ml.services.ml_engine import ml_engine
from app.ml.training.train_all import persist_model_evaluation_to_db
from app.ml.training.train_intrusion import train_intrusion_model
from app.ml.training.train_malware import train_malware_model
from app.ml.training.train_phishing import train_phishing_model
from app.models import (
    AuditLog,
    DatasetVersion,
    ModelDriftEvent,
    ModelEvaluation,
    ModelPrediction,
    ModelRegistry,
    ModelTrainingRun,
    User,
)
from app.security.auth import get_current_user, record_audit_log, require_roles

router = APIRouter(prefix="/api/models", tags=["ML Model Registry & Governance"])


@router.get("")
def list_registered_models(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = db.query(ModelRegistry).order_by(ModelRegistry.id.asc()).all()
    runtime_status = ml_engine.get_models_status()
    out = []
    for m in rows:
        latest_eval = (
            db.query(ModelEvaluation)
            .filter(ModelEvaluation.model_id == m.id)
            .order_by(ModelEvaluation.evaluated_at.desc())
            .first()
        )
        dv = (
            db.query(DatasetVersion).filter(DatasetVersion.id == m.dataset_version_id).first()
            if m.dataset_version_id
            else None
        )
        open_drifts = (
            db.query(ModelDriftEvent)
            .filter(ModelDriftEvent.model_id == m.id, ModelDriftEvent.resolved_at.is_(None))
            .count()
        )
        pred_count = db.query(ModelPrediction).filter(ModelPrediction.model_key == m.model_key).count()
        rt = runtime_status.get(m.model_key, {})
        rt_metrics = rt.get("metrics") or {}

        out.append(
            {
                "id": m.id,
                "model_key": m.model_key,
                "display_name": m.display_name,
                "domain": m.domain,
                "algorithm": m.algorithm,
                "current_version": m.current_version,
                "status": m.status,
                "is_production": m.is_production,
                "runtime_loaded": bool(rt.get("available")),
                "last_trained_at": m.last_trained_at.isoformat() if m.last_trained_at else None,
                "dataset_version": dv.version_tag if dv else None,
                "dataset_records": dv.record_count if dv else rt_metrics.get("dataset_rows"),
                "open_drift_alerts": open_drifts,
                "prediction_count": pred_count,
                "evaluation": {
                    "accuracy": latest_eval.accuracy,
                    "precision": latest_eval.precision_score,
                    "recall": latest_eval.recall_score,
                    "f1_score": latest_eval.f1_score,
                    "roc_auc": latest_eval.roc_auc,
                    "pr_auc": latest_eval.pr_auc,
                    "false_positive_rate": latest_eval.false_positive_rate,
                    "false_negative_rate": latest_eval.false_negative_rate,
                    "brier_score": latest_eval.brier_score,
                    "confusion_matrix": latest_eval.confusion_matrix_json,
                    "per_class_metrics": latest_eval.per_class_metrics_json,
                    "cv_scores": latest_eval.cv_scores_json,
                    "feature_importances": latest_eval.feature_importances_json,
                    "evaluated_at": latest_eval.evaluated_at.isoformat(),
                }
                if latest_eval
                else rt_metrics,
                "algorithm_comparison": rt_metrics.get("algorithm_comparison", {}),
            }
        )
    return {"models": out}


@router.get("/{model_key}/history")
def get_model_history(
    model_key: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    reg = db.query(ModelRegistry).filter(ModelRegistry.model_key == model_key).first()
    if not reg:
        raise HTTPException(status_code=404, detail="Model not found in registry")
    runs = (
        db.query(ModelTrainingRun)
        .filter(ModelTrainingRun.model_id == reg.id)
        .order_by(ModelTrainingRun.started_at.desc())
        .limit(20)
        .all()
    )
    evals = (
        db.query(ModelEvaluation)
        .filter(ModelEvaluation.model_id == reg.id)
        .order_by(ModelEvaluation.evaluated_at.desc())
        .limit(20)
        .all()
    )
    drifts = (
        db.query(ModelDriftEvent)
        .filter(ModelDriftEvent.model_id == reg.id)
        .order_by(ModelDriftEvent.detected_at.desc())
        .limit(10)
        .all()
    )
    return {
        "model_key": reg.model_key,
        "training_runs": [
            {
                "run_code": r.run_code,
                "algorithm": r.algorithm,
                "train_rows": r.train_rows,
                "test_rows": r.test_rows,
                "status": r.status,
                "duration_ms": r.duration_ms,
                "notes": r.notes,
                "started_at": r.started_at.isoformat(),
            }
            for r in runs
        ],
        "evaluations": [
            {
                "accuracy": e.accuracy,
                "precision": e.precision_score,
                "recall": e.recall_score,
                "f1_score": e.f1_score,
                "roc_auc": e.roc_auc,
                "pr_auc": e.pr_auc,
                "false_positive_rate": e.false_positive_rate,
                "false_negative_rate": e.false_negative_rate,
                "brier_score": e.brier_score,
                "evaluated_at": e.evaluated_at.isoformat(),
            }
            for e in evals
        ],
        "drift_events": [
            {
                "drift_type": d.drift_type,
                "severity": d.severity,
                "drift_score": d.drift_score,
                "requires_retraining": d.requires_retraining,
                "details": d.details_json,
                "detected_at": d.detected_at.isoformat(),
                "resolved_at": d.resolved_at.isoformat() if d.resolved_at else None,
            }
            for d in drifts
        ],
    }


@router.post("/{model_key}/retrain")
def retrain_model(
    model_key: str,
    use_existing_csv: bool = True,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    trainers = {
        "phishing_rf": train_phishing_model,
        "intrusion_if": train_intrusion_model,
        "malware_rf": train_malware_model,
    }
    fn = trainers.get(model_key)
    if not fn:
        raise HTTPException(status_code=404, detail=f"Unknown model key '{model_key}'")

    t0 = time.perf_counter()
    metrics = fn(use_existing_csv=use_existing_csv)
    dur_ms = int((time.perf_counter() - t0) * 1000)

    ml_engine.load_models()
    persist_model_evaluation_to_db(
        db,
        model_key=model_key,
        metrics=metrics,
        duration_ms=dur_ms,
        notes=f"Retrained via API by {current_user.username}",
    )
    record_audit_log(
        db,
        category="ml_analysis",
        action="model_retrained",
        resource_type="model_registry",
        resource_id=model_key,
        user=current_user,
        details={"f1_score": metrics.get("f1_score"), "roc_auc": metrics.get("roc_auc"), "duration_ms": dur_ms},
    )
    return {"status": "retrained", "model_key": model_key, "duration_ms": dur_ms, "metrics": metrics}


@router.post("/{model_key}/check-drift")
def check_drift(
    model_key: str,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    return ml_engine.check_model_drift(db, model_key)
