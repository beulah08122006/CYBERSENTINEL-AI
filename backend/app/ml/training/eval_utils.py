from typing import Any, Optional
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score


def compute_binary_evaluation(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: Optional[np.ndarray] = None,
) -> dict[str, Any]:
    """Compute honest held-out evaluation metrics without leakage."""
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = round(fp / max(1, fp + tn), 4)
    fnr = round(fn / max(1, fn + tp), 4)

    roc_auc = None
    pr_auc = None
    brier = None
    if y_prob is not None and len(np.unique(y_true)) == 2:
        roc_auc = round(float(roc_auc_score(y_true, y_prob)), 4)
        pr_auc = round(float(average_precision_score(y_true, y_prob)), 4)
        if np.min(y_prob) >= 0.0 and np.max(y_prob) <= 1.0:
            brier = round(float(brier_score_loss(y_true, y_prob)), 4)

    report = classification_report(y_true, y_pred, labels=[0, 1], output_dict=True, zero_division=0)
    per_class = {
        str(k): {
            "precision": round(float(v["precision"]), 4),
            "recall": round(float(v["recall"]), 4),
            "f1_score": round(float(v["f1-score"]), 4),
            "support": int(v["support"]),
        }
        for k, v in report.items()
        if k in {"0", "1"}
    }

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "brier_score": brier,
        "confusion_matrix": cm.tolist(),
        "per_class_metrics": per_class,
    }


def compute_train_cv_scores(estimator, X_train, y_train, cv_splits: int = 5) -> dict[str, Any]:
    """Run stratified cross-validation strictly on the training split."""
    skf = StratifiedKFold(n_splits=cv_splits, shuffle=True, random_state=42)
    f1_scores = cross_val_score(estimator, X_train, y_train, cv=skf, scoring="f1")
    return {
        "cv_folds": cv_splits,
        "f1_mean": round(float(np.mean(f1_scores)), 4),
        "f1_std": round(float(np.std(f1_scores)), 4),
        "fold_scores": [round(float(s), 4) for s in f1_scores],
    }
