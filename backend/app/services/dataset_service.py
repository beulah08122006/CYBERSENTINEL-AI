import hashlib
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.models import AuditLog, Dataset, DatasetRecordMetadata, DatasetVersion, ModelRegistry, User

settings = get_settings()

DOMAIN_REQUIRED_COLUMNS: dict[str, list[str]] = {
    "phishing": [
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
        "label",
    ],
    "intrusion": [
        "failed_login_freq",
        "login_hour_deviation",
        "ip_change_freq",
        "device_change_freq",
        "access_pattern_deviation",
        "session_velocity_score",
        "label",
    ],
    "malware": [
        "file_size_kb",
        "is_executable_ext",
        "is_script_ext",
        "shannon_entropy",
        "is_signed",
        "suspicious_string_count",
        "double_extension",
        "hash_known_malicious",
        "label",
    ],
}


def get_datasets_dir() -> Path:
    return settings.base_dir / "app" / "ml" / "datasets"


def compute_file_sha256(path: Path) -> str:
    if not path.exists():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def normalize_labels(series: pd.Series) -> pd.Series:
    mapping = {
        "phishing": 1,
        "malicious": 1,
        "suspicious": 1,
        "anomalous": 1,
        "anomaly": 1,
        "attack": 1,
        "1": 1,
        "true": 1,
        "legitimate": 0,
        "benign": 0,
        "normal": 0,
        "clean": 0,
        "0": 0,
        "false": 0,
    }
    if pd.api.types.is_numeric_dtype(series):
        return series.fillna(0).astype(int).clip(0, 1)
    return (
        series.astype(str)
        .str.strip()
        .str.lower()
        .map(lambda v: mapping.get(v, 1 if v not in {"0", "benign", "normal", "legitimate"} else 0))
        .astype(int)
    )


def validate_and_clean_dataframe(
    df: pd.DataFrame,
    *,
    domain: str,
    split_strategy: str = "stratified_holdout",
    test_size: float = 0.25,
) -> dict[str, Any]:
    """Validate schema, profile missing/duplicate counts, clean dataframe, and compute leakage-safe splits."""
    errors: list[str] = []
    required = DOMAIN_REQUIRED_COLUMNS.get(domain, ["label"])
    missing_cols = [c for c in required if c not in df.columns]
    if missing_cols:
        errors.append(f"Missing required columns for {domain}: {', '.join(missing_cols)}")
        return {
            "valid": False,
            "errors": errors,
            "cleaned_df": df,
            "missing_values_count": int(df.isna().sum().sum()),
            "duplicate_count": int(df.duplicated().sum()),
            "record_count": int(len(df)),
            "label_distribution": {},
            "imbalance_ratio": 1.0,
            "quality_status": "failed",
            "schema_columns": [{"name": str(c), "dtype": str(df[c].dtype)} for c in df.columns],
            "feature_stats": {},
            "train_count": 0,
            "test_count": 0,
        }

    missing_values_count = int(df[required].isna().sum().sum())
    duplicate_count = int(df.duplicated(subset=required).sum())

    cleaned = df.copy()
    cleaned = cleaned.drop_duplicates(subset=required).reset_index(drop=True)
    cleaned["label"] = normalize_labels(cleaned["label"])

    feature_cols = [c for c in required if c != "label"]
    feature_stats: dict[str, Any] = {}
    for col in feature_cols:
        cleaned[col] = pd.to_numeric(cleaned[col], errors="coerce")
        if cleaned[col].isna().any():
            median_val = float(cleaned[col].median()) if not cleaned[col].dropna().empty else 0.0
            cleaned[col] = cleaned[col].fillna(median_val)
        feature_stats[col] = {
            "mean": round(float(cleaned[col].mean()), 4),
            "std": round(float(cleaned[col].std(ddof=0)), 4),
            "min": round(float(cleaned[col].min()), 4),
            "max": round(float(cleaned[col].max()), 4),
        }

    counts = cleaned["label"].value_counts().to_dict()
    label_distribution = {str(k): int(v) for k, v in counts.items()}
    if len(counts) < 2:
        errors.append("Dataset contains fewer than 2 distinct target classes after normalization.")
    imbalance_ratio = (
        round(max(counts.values()) / max(1, min(counts.values())), 2)
        if counts
        else 1.0
    )

    # Leakage-safe train/test sizing preview
    n_rows = len(cleaned)
    if n_rows < 20:
        errors.append(f"Dataset too small ({n_rows} rows); minimum 20 unique rows required.")

    train_count = int(round(n_rows * (1.0 - test_size)))
    test_count = n_rows - train_count
    if len(counts) >= 2 and n_rows >= 20:
        if split_strategy == "time_aware" and "timestamp" in cleaned.columns:
            cleaned = cleaned.sort_values("timestamp").reset_index(drop=True)
        elif split_strategy == "group_aware" and "group_id" in cleaned.columns and cleaned["group_id"].nunique() >= 4:
            gss = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=42)
            tr_idx, te_idx = next(gss.split(cleaned[feature_cols], cleaned["label"], groups=cleaned["group_id"]))
            train_count, test_count = len(tr_idx), len(te_idx)
        else:
            tr_df, te_df = train_test_split(
                cleaned, test_size=test_size, random_state=42, stratify=cleaned["label"]
            )
            train_count, test_count = len(tr_df), len(te_df)

    if errors:
        quality_status = "failed"
    elif missing_values_count > 0 or duplicate_count > 0 or imbalance_ratio > 5.0:
        quality_status = "warnings"
    else:
        quality_status = "passed"

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "cleaned_df": cleaned,
        "missing_values_count": missing_values_count,
        "duplicate_count": duplicate_count,
        "record_count": int(n_rows),
        "label_distribution": label_distribution,
        "imbalance_ratio": imbalance_ratio,
        "quality_status": quality_status,
        "schema_columns": [{"name": str(c), "dtype": str(cleaned[c].dtype)} for c in cleaned.columns],
        "feature_stats": feature_stats,
        "train_count": int(train_count),
        "test_count": int(test_count),
    }


def ingest_dataset_csv(
    db: Session,
    *,
    dataset_code: str,
    name: str,
    domain: str,
    source_name: str,
    license_info: str,
    description: str,
    csv_bytes: bytes,
    version_tag: str = "1.1.0",
    split_strategy: str = "stratified_holdout",
    provenance_notes: str = "",
    actor: Optional[User] = None,
) -> dict[str, Any]:
    raw_df = pd.read_csv(io.BytesIO(csv_bytes))
    audit = validate_and_clean_dataframe(raw_df, domain=domain, split_strategy=split_strategy)
    if not audit["valid"]:
        return {"ok": False, "errors": audit["errors"], "quality_status": audit["quality_status"]}

    ds_dir = get_datasets_dir()
    ds_dir.mkdir(parents=True, exist_ok=True)
    safe_code = dataset_code.upper().replace(" ", "_")
    target_file = ds_dir / f"{domain}_dataset.csv"
    audit["cleaned_df"].to_csv(target_file, index=False)
    checksum = compute_file_sha256(target_file)

    ds = db.query(Dataset).filter(Dataset.dataset_code == safe_code).first()
    if not ds:
        ds = Dataset(
            dataset_code=safe_code,
            name=name,
            domain=domain,
            source_name=source_name,
            license_info=license_info,
            description=description,
            current_version=version_tag,
            status="ready",
        )
        db.add(ds)
        db.flush()
    else:
        ds.current_version = version_tag
        ds.source_name = source_name
        ds.license_info = license_info
        ds.status = "ready"

    ver = DatasetVersion(
        dataset_id=ds.id,
        version_tag=version_tag,
        file_path=f"app/ml/datasets/{target_file.name}",
        sha256_checksum=checksum,
        record_count=audit["record_count"],
        label_distribution_json=audit["label_distribution"],
        missing_values_count=audit["missing_values_count"],
        duplicate_count=audit["duplicate_count"],
        quality_status=audit["quality_status"],
        split_strategy=split_strategy,
        train_count=audit["train_count"],
        test_count=audit["test_count"],
        provenance_notes=provenance_notes or f"Ingested and cleaned from {source_name}.",
    )
    db.add(ver)
    db.flush()

    db.add(
        DatasetRecordMetadata(
            version_id=ver.id,
            schema_columns_json=audit["schema_columns"],
            feature_stats_json=audit["feature_stats"],
            validation_errors_json=audit["errors"],
            imbalance_ratio=audit["imbalance_ratio"],
        )
    )

    # Mark associated models as needing retraining when a new dataset version lands
    for m in db.query(ModelRegistry).filter(ModelRegistry.domain == domain).all():
        m.status = "needs_retraining"

    db.add(
        AuditLog(
            actor_user_id=actor.id if actor else None,
            actor_username=actor.username if actor else "system",
            actor_role=actor.role.name if actor and actor.role else "system",
            category="ml_analysis",
            action="dataset_ingested",
            resource_type="dataset",
            resource_id=f"{safe_code}@{version_tag}",
            status="success",
            details_json={
                "domain": domain,
                "records": audit["record_count"],
                "duplicates_removed": audit["duplicate_count"],
                "missing_imputed": audit["missing_values_count"],
                "quality_status": audit["quality_status"],
            },
        )
    )
    db.commit()
    return {
        "ok": True,
        "dataset_code": safe_code,
        "version_id": ver.id,
        "version_tag": version_tag,
        "checksum": checksum,
        "record_count": audit["record_count"],
        "missing_values_count": audit["missing_values_count"],
        "duplicate_count": audit["duplicate_count"],
        "label_distribution": audit["label_distribution"],
        "imbalance_ratio": audit["imbalance_ratio"],
        "quality_status": audit["quality_status"],
        "train_count": audit["train_count"],
        "test_count": audit["test_count"],
    }


def sync_existing_datasets_metadata(db: Session) -> list[dict[str, Any]]:
    """Inspect CSV files on disk and ensure DatasetVersion + DatasetRecordMetadata reflect actual file stats."""
    ds_dir = get_datasets_dir()
    summaries = []
    for ds in db.query(Dataset).all():
        latest_ver = (
            db.query(DatasetVersion)
            .filter(DatasetVersion.dataset_id == ds.id)
            .order_by(DatasetVersion.id.desc())
            .first()
        )
        csv_path = ds_dir / f"{ds.domain}_dataset.csv"
        if csv_path.exists() and latest_ver:
            df = pd.read_csv(csv_path)
            audit = validate_and_clean_dataframe(df, domain=ds.domain, split_strategy=latest_ver.split_strategy)
            latest_ver.sha256_checksum = compute_file_sha256(csv_path)
            latest_ver.record_count = audit["record_count"]
            latest_ver.label_distribution_json = audit["label_distribution"]
            latest_ver.missing_values_count = audit["missing_values_count"]
            latest_ver.duplicate_count = audit["duplicate_count"]
            latest_ver.quality_status = audit["quality_status"]
            latest_ver.train_count = audit["train_count"]
            latest_ver.test_count = audit["test_count"]

            meta = (
                db.query(DatasetRecordMetadata)
                .filter(DatasetRecordMetadata.version_id == latest_ver.id)
                .first()
            )
            if meta:
                meta.schema_columns_json = audit["schema_columns"]
                meta.feature_stats_json = audit["feature_stats"]
                meta.validation_errors_json = audit["errors"]
                meta.imbalance_ratio = audit["imbalance_ratio"]
            summaries.append({"dataset_code": ds.dataset_code, "records": audit["record_count"], "quality": audit["quality_status"]})
    db.commit()
    return summaries
