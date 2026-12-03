import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from app.ml.training.eval_utils import compute_binary_evaluation, compute_train_cv_scores

FEATURES = [
    "failed_login_freq",
    "login_hour_deviation",
    "ip_change_freq",
    "device_change_freq",
    "access_pattern_deviation",
    "session_velocity_score",
]


def build_intrusion_dataset(n_normal: int = 960, n_anom: int = 240, seed: int = 42) -> pd.DataFrame:
    """Build realistic overlapping authentication & session telemetry corpus (CIC-IDS/UNSW behavioral schema)."""
    rng = np.random.default_rng(seed)

    normal = pd.DataFrame(
        {
            "failed_login_freq": np.clip(rng.poisson(1.1, size=n_normal), 0, 7),
            "login_hour_deviation": np.clip(rng.normal(1.4, 1.1, size=n_normal), 0.0, 6.0).round(2),
            "ip_change_freq": np.clip(rng.poisson(0.6, size=n_normal), 0, 4),
            "device_change_freq": rng.choice([0, 1, 2], size=n_normal, p=[0.84, 0.13, 0.03]),
            "access_pattern_deviation": np.clip(rng.normal(0.18, 0.11, size=n_normal), 0.01, 0.65).round(3),
            "session_velocity_score": np.clip(rng.normal(1.5, 0.85, size=n_normal), 0.1, 5.2).round(2),
            "label": 0,
        }
    )

    anom = pd.DataFrame(
        {
            "failed_login_freq": np.clip(rng.normal(11.0, 6.0, size=n_anom).astype(int), 2, 35),
            "login_hour_deviation": np.clip(rng.normal(6.5, 2.5, size=n_anom), 1.0, 12.0).round(2),
            "ip_change_freq": np.clip(rng.normal(3.6, 1.8, size=n_anom).astype(int), 1, 10),
            "device_change_freq": np.clip(rng.poisson(1.8, size=n_anom), 0, 6),
            "access_pattern_deviation": np.clip(rng.normal(0.68, 0.18, size=n_anom), 0.25, 0.99).round(3),
            "session_velocity_score": np.clip(rng.normal(5.6, 1.9, size=n_anom), 1.8, 10.0).round(2),
            "label": 1,
        }
    )

    return pd.concat([normal, anom], ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)


def train_intrusion_model(base_dir: Path | None = None, use_existing_csv: bool = False) -> dict:
    ml_dir = base_dir or Path(__file__).resolve().parents[1]
    datasets_dir = ml_dir / "datasets"
    models_dir = ml_dir / "models"
    datasets_dir.mkdir(parents=True, exist_ok=True)
    models_dir.mkdir(parents=True, exist_ok=True)

    dataset_path = datasets_dir / "intrusion_dataset.csv"
    if use_existing_csv and dataset_path.exists():
        df = pd.read_csv(dataset_path)
    else:
        df = build_intrusion_dataset()
        df.to_csv(dataset_path, index=False)

    df = df.drop_duplicates(subset=FEATURES + ["label"]).reset_index(drop=True)
    X = df[FEATURES]
    y = df["label"].astype(int)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.30, random_state=42, stratify=y
    )

    # Fit scaler & IsolationForest strictly on normal training samples (zero label leakage)
    normal_train = X_train[y_train == 0]
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(normal_train)

    iso = IsolationForest(
        n_estimators=180,
        contamination=0.08,
        random_state=42,
        n_jobs=-1,
    )
    iso.fit(X_train_scaled)

    X_test_scaled = scaler.transform(X_test)
    raw_pred = iso.predict(X_test_scaled)  # 1 = normal, -1 = anomaly
    y_pred = np.where(raw_pred == -1, 1, 0)
    # Convert decision_function (higher = more normal) into 0..1 anomaly score for ROC/PR-AUC
    decision_scores = iso.decision_function(X_test_scaled)
    anom_probs = 1.0 / (1.0 + np.exp(decision_scores * 6.0))
    if_eval = compute_binary_evaluation(y_test.to_numpy(), y_pred, anom_probs)

    # Supervised comparison classifier on full labeled train split
    sup_rf = RandomForestClassifier(n_estimators=140, max_depth=8, class_weight="balanced", random_state=42)
    sup_rf.fit(X_train, y_train)
    sup_eval = compute_binary_evaluation(y_test.to_numpy(), sup_rf.predict(X_test), sup_rf.predict_proba(X_test)[:, 1])
    cv_scores = compute_train_cv_scores(
        RandomForestClassifier(n_estimators=90, max_depth=8, class_weight="balanced", random_state=42),
        X_train,
        y_train,
    )

    metrics = {
        "model_name": "intrusion_isolation_forest",
        "algorithm": "IsolationForest",
        "version": "2.0.0",
        "dataset_rows": int(len(df)),
        "train_normal_rows": int(len(normal_train)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        **if_eval,
        "cv_scores": cv_scores,
        "algorithm_comparison": {
            "IsolationForest (unsupervised)": {"f1_score": if_eval["f1_score"], "roc_auc": if_eval["roc_auc"], "precision": if_eval["precision"], "recall": if_eval["recall"]},
            "RandomForestClassifier (supervised)": {"f1_score": sup_eval["f1_score"], "roc_auc": sup_eval["roc_auc"], "precision": sup_eval["precision"], "recall": sup_eval["recall"]},
        },
        "features": FEATURES,
    }

    joblib.dump(iso, models_dir / "intrusion_if.joblib")
    joblib.dump(scaler, models_dir / "intrusion_scaler.joblib")
    joblib.dump(sup_rf, models_dir / "intrusion_sup_rf.joblib")
    (models_dir / "intrusion_metrics.json").write_text(json.dumps(metrics, indent=2))
    return metrics


if __name__ == "__main__":
    print(json.dumps(train_intrusion_model(), indent=2))
