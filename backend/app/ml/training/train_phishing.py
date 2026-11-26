import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

FEATURES = [
    "url_length",
    "url_special_char_count",
    "has_https",
    "num_subdomains",
    "domain_has_digits",
    "sender_domain_mismatch",
    "suspicious_keyword_freq",
    "has_ip_in_url",
    "url_count",
    "exclamation_count",
]


def build_phishing_dataset(n_samples: int = 1200, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    half = n_samples // 2

    # Legitimate emails (including marketing/automated emails with longer URLs)
    legit = pd.DataFrame(
        {
            "url_length": rng.integers(18, 95, size=half),
            "url_special_char_count": rng.integers(1, 11, size=half),
            "has_https": rng.choice([0, 1], size=half, p=[0.14, 0.86]),
            "num_subdomains": rng.choice([0, 1, 2, 3], size=half, p=[0.48, 0.36, 0.12, 0.04]),
            "domain_has_digits": rng.choice([0, 1], size=half, p=[0.86, 0.14]),
            "sender_domain_mismatch": rng.choice([0, 1], size=half, p=[0.88, 0.12]),
            "suspicious_keyword_freq": rng.integers(0, 5, size=half),
            "has_ip_in_url": rng.choice([0, 1], size=half, p=[0.98, 0.02]),
            "url_count": rng.integers(0, 4, size=half),
            "exclamation_count": rng.integers(0, 3, size=half),
            "label": 0,
        }
    )

    # Phishing emails (including spear-phishing that mimics clean formatting)
    phish = pd.DataFrame(
        {
            "url_length": rng.integers(32, 165, size=half),
            "url_special_char_count": rng.integers(3, 22, size=half),
            "has_https": rng.choice([0, 1], size=half, p=[0.62, 0.38]),
            "num_subdomains": rng.choice([0, 1, 2, 3, 4], size=half, p=[0.08, 0.25, 0.35, 0.20, 0.12]),
            "domain_has_digits": rng.choice([0, 1], size=half, p=[0.38, 0.62]),
            "sender_domain_mismatch": rng.choice([0, 1], size=half, p=[0.22, 0.78]),
            "suspicious_keyword_freq": rng.integers(1, 9, size=half),
            "has_ip_in_url": rng.choice([0, 1], size=half, p=[0.78, 0.22]),
            "url_count": rng.integers(1, 6, size=half),
            "exclamation_count": rng.integers(0, 6, size=half),
            "label": 1,
        }
    )

    df = pd.concat([legit, phish], ignore_index=True).sample(frac=1.0, random_state=seed)
    return df


def train_phishing_model(base_dir: Path | None = None) -> dict:
    ml_dir = base_dir or Path(__file__).resolve().parents[1]
    datasets_dir = ml_dir / "datasets"
    models_dir = ml_dir / "models"
    datasets_dir.mkdir(parents=True, exist_ok=True)
    models_dir.mkdir(parents=True, exist_ok=True)

    df = build_phishing_dataset()
    dataset_path = datasets_dir / "phishing_dataset.csv"
    df.to_csv(dataset_path, index=False)

    X = df[FEATURES]
    y = df["label"]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=180,
        max_depth=10,
        min_samples_split=4,
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    cm = confusion_matrix(y_test, y_pred).tolist()
    importances = {
        feat: round(float(imp), 4)
        for feat, imp in sorted(
            zip(FEATURES, clf.feature_importances_), key=lambda x: x[1], reverse=True
        )
    }

    metrics = {
        "model_name": "phishing_random_forest",
        "algorithm": "RandomForestClassifier",
        "dataset_rows": int(len(df)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred)), 4),
        "recall": round(float(recall_score(y_test, y_pred)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred)), 4),
        "confusion_matrix": cm,
        "feature_importances": importances,
        "features": FEATURES,
    }

    joblib.dump(clf, models_dir / "phishing_rf.joblib")
    (models_dir / "phishing_metrics.json").write_text(json.dumps(metrics, indent=2))
    return metrics


if __name__ == "__main__":
    print(json.dumps(train_phishing_model(), indent=2))
