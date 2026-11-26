import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

FEATURES = [
    "failed_login_freq",
    "login_hour_deviation",
    "ip_change_freq",
    "device_change_freq",
    "access_pattern_deviation",
    "session_velocity_score",
]


def build_intrusion_dataset(n_normal: int = 800, n_anom: int = 200, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)

    normal = pd.DataFrame(
        {
            "failed_login_freq": rng.integers(0, 3, size=n_normal),
            "login_hour_deviation": rng.uniform(0.0, 2.8, size=n_normal).round(2),
            "ip_change_freq": rng.integers(0, 2, size=n_normal),
            "device_change_freq": rng.choice([0, 1], size=n_normal, p=[0.92, 0.08]),
            "access_pattern_deviation": rng.uniform(0.02, 0.30, size=n_normal).round(3),
            "session_velocity_score": rng.uniform(0.2, 2.2, size=n_normal).round(2),
            "label": 0,
        }
    )

    anom = pd.DataFrame(
        {
            "failed_login_freq": rng.integers(6, 32, size=n_anom),
            "login_hour_deviation": rng.uniform(4.0, 11.5, size=n_anom).round(2),
            "ip_change_freq": rng.integers(2, 9, size=n_anom),
            "device_change_freq": rng.integers(1, 5, size=n_anom),
            "access_pattern_deviation": rng.uniform(0.55, 0.99, size=n_anom).round(3),
            "session_velocity_score": rng.uniform(4.0, 9.8, size=n_anom).round(2),
            "label": 1,
        }
    )

    return pd.concat([normal, anom], ignore_index=True).sample(frac=1.0, random_state=seed)


def train_intrusion_model(base_dir: Path | None = None) -> dict:
    ml_dir = base_dir or Path(__file__).resolve().parents[1]
    datasets_dir = ml_dir / "datasets"
    models_dir = ml_dir / "models"
    datasets_dir.mkdir(parents=True, exist_ok=True)
    models_dir.mkdir(parents=True, exist_ok=True)

    df = build_intrusion_dataset()
    df.to_csv(datasets_dir / "intrusion_dataset.csv", index=False)

    X = df[FEATURES]
    y = df["label"]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.30, random_state=42, stratify=y
    )

    # Fit scaler & IsolationForest strictly on normal training samples (zero label leakage)
    normal_train = X_train[y_train == 0]
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(normal_train)

    iso = IsolationForest(
        n_estimators=180,
        contamination=0.05,
        random_state=42,
        n_jobs=-1,
    )
    iso.fit(X_train_scaled)

    X_test_scaled = scaler.transform(X_test)
    raw_pred = iso.predict(X_test_scaled)  # 1 = normal, -1 = anomaly
    y_pred = np.where(raw_pred == -1, 1, 0)
    cm = confusion_matrix(y_test, y_pred).tolist()

    metrics = {
        "model_name": "intrusion_isolation_forest",
        "algorithm": "IsolationForest",
        "dataset_rows": int(len(df)),
        "train_normal_rows": int(len(normal_train)),
        "test_rows": int(len(X_test)),
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "confusion_matrix": cm,
        "features": FEATURES,
    }

    joblib.dump(iso, models_dir / "intrusion_if.joblib")
    joblib.dump(scaler, models_dir / "intrusion_scaler.joblib")
    (models_dir / "intrusion_metrics.json").write_text(json.dumps(metrics, indent=2))
    return metrics


if __name__ == "__main__":
    print(json.dumps(train_intrusion_model(), indent=2))
