import json
from typing import Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session
from app.database.session import get_db
from app.models import Dataset, DatasetRecordMetadata, DatasetVersion, ModelRegistry, User
from app.security.auth import get_current_user, require_roles
from app.services.dataset_service import (
    get_datasets_dir,
    ingest_dataset_csv,
    sync_existing_datasets_metadata,
)

router = APIRouter(prefix="/api/datasets", tags=["Datasets & Data Engineering"])


@router.get("")
def list_datasets(
    domain: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Dataset)
    if domain:
        q = q.filter(Dataset.domain == domain)
    datasets = q.order_by(Dataset.id.asc()).all()

    models_by_domain: dict[str, list[str]] = {}
    for m in db.query(ModelRegistry).all():
        models_by_domain.setdefault(m.domain, []).append(f"{m.model_key} ({m.status})")

    out = []
    for ds in datasets:
        latest = (
            db.query(DatasetVersion)
            .filter(DatasetVersion.dataset_id == ds.id)
            .order_by(DatasetVersion.id.desc())
            .first()
        )
        meta = (
            db.query(DatasetRecordMetadata)
            .filter(DatasetRecordMetadata.version_id == latest.id)
            .first()
            if latest
            else None
        )
        out.append(
            {
                "id": ds.id,
                "dataset_code": ds.dataset_code,
                "name": ds.name,
                "domain": ds.domain,
                "source_name": ds.source_name,
                "license_info": ds.license_info,
                "description": ds.description,
                "current_version": ds.current_version,
                "status": ds.status,
                "updated_at": ds.updated_at.isoformat(),
                "associated_models": models_by_domain.get(ds.domain, []),
                "latest_version": {
                    "version_tag": latest.version_tag,
                    "record_count": latest.record_count,
                    "label_distribution": latest.label_distribution_json,
                    "missing_values_count": latest.missing_values_count,
                    "duplicate_count": latest.duplicate_count,
                    "quality_status": latest.quality_status,
                    "split_strategy": latest.split_strategy,
                    "train_count": latest.train_count,
                    "test_count": latest.test_count,
                    "sha256_checksum": latest.sha256_checksum,
                    "provenance_notes": latest.provenance_notes,
                    "imbalance_ratio": meta.imbalance_ratio if meta else 1.0,
                    "feature_stats": meta.feature_stats_json if meta else {},
                }
                if latest
                else None,
            }
        )
    return {"datasets": out}


@router.get("/vulnerability-kb")
def get_vulnerability_kb(current_user: User = Depends(get_current_user)):
    kb_path = get_datasets_dir() / "vulnerability_kb.json"
    if not kb_path.exists():
        raise HTTPException(status_code=404, detail="Vulnerability knowledge corpus not found")
    return json.loads(kb_path.read_text(encoding="utf-8"))


@router.get("/{dataset_code}")
def get_dataset_detail(
    dataset_code: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ds = db.query(Dataset).filter(Dataset.dataset_code == dataset_code.upper()).first()
    if not ds:
        raise HTTPException(status_code=404, detail="Dataset not found")
    versions = (
        db.query(DatasetVersion)
        .filter(DatasetVersion.dataset_id == ds.id)
        .order_by(DatasetVersion.id.desc())
        .all()
    )
    return {
        "dataset": {
            "dataset_code": ds.dataset_code,
            "name": ds.name,
            "domain": ds.domain,
            "source_name": ds.source_name,
            "license_info": ds.license_info,
            "current_version": ds.current_version,
            "status": ds.status,
        },
        "versions": [
            {
                "id": v.id,
                "version_tag": v.version_tag,
                "record_count": v.record_count,
                "label_distribution": v.label_distribution_json,
                "missing_values_count": v.missing_values_count,
                "duplicate_count": v.duplicate_count,
                "quality_status": v.quality_status,
                "split_strategy": v.split_strategy,
                "train_count": v.train_count,
                "test_count": v.test_count,
                "sha256_checksum": v.sha256_checksum,
                "provenance_notes": v.provenance_notes,
                "created_at": v.created_at.isoformat(),
            }
            for v in versions
        ],
    }


@router.post("/ingest")
async def upload_and_ingest_dataset(
    file: UploadFile = File(...),
    dataset_code: str = Form(...),
    name: str = Form(...),
    domain: str = Form(..., pattern="^(phishing|intrusion|malware)$"),
    source_name: str = Form(default="Analyst Upload"),
    license_info: str = Form(default="Authorized Internal / Research"),
    description: str = Form(default="Uploaded dataset"),
    version_tag: str = Form(default="1.1.0"),
    split_strategy: str = Form(default="stratified_holdout"),
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    if not (file.filename or "").lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only CSV datasets are supported for ingestion")
    max_csv_bytes = 10 * 1024 * 1024
    raw_bytes = await file.read(max_csv_bytes + 1)
    if len(raw_bytes) > max_csv_bytes:
        raise HTTPException(status_code=413, detail="Dataset CSV exceeds 10 MB upload limit")
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded CSV file is empty")

    res = ingest_dataset_csv(
        db,
        dataset_code=dataset_code,
        name=name,
        domain=domain,
        source_name=source_name,
        license_info=license_info,
        description=description,
        csv_bytes=raw_bytes,
        version_tag=version_tag,
        split_strategy=split_strategy,
        actor=current_user,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=422, detail={"errors": res.get("errors"), "quality_status": "failed"})
    return res


@router.post("/sync")
def sync_datasets_metadata(
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    return {"synced": sync_existing_datasets_metadata(db)}
