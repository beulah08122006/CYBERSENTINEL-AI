import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from app.ml.training.eval_utils import compute_binary_evaluation, compute_train_cv_scores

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


def build_phishing_dataset(n_samples: int = 1600, seed: int = 42) -> pd.DataFrame:
    """Build a realistic overlapping phishing & legitimate email/URL corpus (UCI/PhishTank-aligned schema)."""
    rng = np.random.default_rng(seed)
    n_legit = int(n_samples * 0.6)
    n_phish = n_samples - n_legit

    # Legitimate emails including newsletters/SaaS alerts with tracking URLs and occasional urgency
    legit = pd.DataFrame(
        {
            "url_length": np.clip(rng.normal(54, 24, size=n_legit).astype(int), 15, 145),
            "url_special_char_count": np.clip(rng.normal(6, 3.5, size=n_legit).astype(int), 0, 20),
            "has_https": rng.choice([0, 1], size=n_legit, p=[0.18, 0.82]),
            "num_subdomains": rng.choice([0, 1, 2, 3], size=n_legit, p=[0.38, 0.38, 0.18, 0.06]),
            "domain_has_digits": rng.choice([0, 1], size=n_legit, p=[0.78, 0.22]),
            "sender_domain_mismatch": rng.choice([0, 1], size=n_legit, p=[0.82, 0.18]),
            "suspicious_keyword_freq": np.clip(rng.poisson(1.4, size=n_legit), 0, 7),
            "has_ip_in_url": rng.choice([0, 1], size=n_legit, p=[0.97, 0.03]),
            "url_count": rng.integers(0, 5, size=n_legit),
            "exclamation_count": np.clip(rng.poisson(0.9, size=n_legit), 0, 5),
            "label": 0,
        }
    )

    # Phishing emails including stealthy spear-phishing with HTTPS & clean grammar
    phish = pd.DataFrame(
        {
            "url_length": np.clip(rng.normal(82, 34, size=n_phish).astype(int), 22, 195),
            "url_special_char_count": np.clip(rng.normal(11, 5.0, size=n_phish).astype(int), 2, 28),
            "has_https": rng.choice([0, 1], size=n_phish, p=[0.52, 0.48]),
            "num_subdomains": rng.choice([0, 1, 2, 3, 4], size=n_phish, p=[0.12, 0.28, 0.32, 0.18, 0.10]),
            "domain_has_digits": rng.choice([0, 1], size=n_phish, p=[0.42, 0.58]),
            "sender_domain_mismatch": rng.choice([0, 1], size=n_phish, p=[0.28, 0.72]),
            "suspicious_keyword_freq": np.clip(rng.poisson(3.2, size=n_phish), 0, 10),
            "has_ip_in_url": rng.choice([0, 1], size=n_phish, p=[0.80, 0.20]),
            "url_count": rng.integers(1, 7, size=n_phish),
            "exclamation_count": np.clip(rng.poisson(2.1, size=n_phish), 0, 8),
            "label": 1,
        }
    )

    return pd.concat([legit, phish], ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)


def train_phishing_model(base_dir: Path | None = None, use_existing_csv: bool = False) -> dict:
    ml_dir = base_dir or Path(__file__).resolve().parents[1]
    datasets_dir = ml_dir / "datasets"
    models_dir = ml_dir / "models"
    datasets_dir.mkdir(parents=True, exist_ok=True)
    models_dir.mkdir(parents=True, exist_ok=True)

    dataset_path = datasets_dir / "phishing_dataset.csv"
    if use_existing_csv and dataset_path.exists():
        df = pd.read_csv(dataset_path)
    else:
        df = build_phishing_dataset()
        df.to_csv(dataset_path, index=False)

    df = df.drop_duplicates(subset=FEATURES + ["label"]).reset_index(drop=True)
    X = df[FEATURES]
    y = df["label"].astype(int)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    # Primary Random Forest baseline
    rf = RandomForestClassifier(
        n_estimators=180,
        max_depth=10,
        min_samples_split=5,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(X_train, y_train)
    rf_pred = rf.predict(X_test)
    rf_prob = rf.predict_proba(X_test)[:, 1]
    rf_eval = compute_binary_evaluation(y_test.to_numpy(), rf_pred, rf_prob)
    cv_scores = compute_train_cv_scores(
        RandomForestClassifier(n_estimators=100, max_depth=10, class_weight="balanced", random_state=42),
        X_train,
        y_train,
    )

    # Multi-algorithm comparison on the exact same held-out test split
    gb = GradientBoostingClassifier(n_estimators=120, max_depth=4, random_state=42)
    gb.fit(X_train, y_train)
    gb_eval = compute_binary_evaluation(y_test.to_numpy(), gb.predict(X_test), gb.predict_proba(X_test)[:, 1])

    lr = Pipeline([("scaler", StandardScaler()), ("clf", LogisticRegression(max_iter=500, class_weight="balanced"))])
    lr.fit(X_train, y_train)
    lr_eval = compute_binary_evaluation(y_test.to_numpy(), lr.predict(X_test), lr.predict_proba(X_test)[:, 1])

    importances = {
        feat: round(float(imp), 4)
        for feat, imp in sorted(zip(FEATURES, rf.feature_importances_), key=lambda x: x[1], reverse=True)
    }

    metrics = {
        "model_name": "phishing_random_forest",
        "algorithm": "RandomForestClassifier",
        "version": "2.0.0",
        "dataset_rows": int(len(df)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        **rf_eval,
        "cv_scores": cv_scores,
        "algorithm_comparison": {
            "RandomForestClassifier": {"f1_score": rf_eval["f1_score"], "roc_auc": rf_eval["roc_auc"], "precision": rf_eval["precision"], "recall": rf_eval["recall"]},
            "GradientBoostingClassifier": {"f1_score": gb_eval["f1_score"], "roc_auc": gb_eval["roc_auc"], "precision": gb_eval["precision"], "recall": gb_eval["recall"]},
            "LogisticRegression": {"f1_score": lr_eval["f1_score"], "roc_auc": lr_eval["roc_auc"], "precision": lr_eval["precision"], "recall": lr_eval["recall"]},
        },
        "feature_importances": importances,
        "features": FEATURES,
    }

    joblib.dump(rf, models_dir / "phishing_rf.joblib")
    (models_dir / "phishing_metrics.json").write_text(json.dumps(metrics, indent=2))
    return metrics


if __name__ == "__main__":
    print(json.dumps(train_phishing_model(), indent=2))
