import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse
from sqlalchemy import or_
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.models import Asset, Incident, InvestigationMemory, SecurityEvent
from app.services.threat_intel import threat_intel_hub

settings = get_settings()

IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_REGEX = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
DOMAIN_REGEX = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|ru|xyz|io|info|biz|top|co|uk|de|local)\b", re.IGNORECASE)
SHA256_REGEX = re.compile(r"\b[a-fA-F0-9]{64}\b")
BRAND_LOOKALIKES = ["microsoft", "google", "paypal", "okta", "office365", "apple", "amazon", "docusign"]
RISKY_ATTACHMENT_EXTS = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".iso", ".lnk", ".zip"}


def calibrate_confidence(score: float, *, has_evidence: bool = True, conflict: bool = False) -> str:
    if not has_evidence:
        return "insufficient_evidence"
    adjusted = float(score) - (0.18 if conflict else 0.0)
    if adjusted >= 0.82:
        return "high"
    if adjusted >= 0.55:
        return "medium"
    if adjusted >= 0.30:
        return "low"
    return "insufficient_evidence"


def tool_extract_observables(payload: dict[str, Any]) -> dict[str, list[str]]:
    blob = " ".join(str(v) for v in payload.values())
    ips = list(dict.fromkeys(IP_REGEX.findall(blob)))
    if payload.get("source_ip") and payload["source_ip"] not in ips:
        ips.append(str(payload["source_ip"]))

    urls = list(dict.fromkeys(list(payload.get("urls") or []) + URL_REGEX.findall(blob)))
    domains = list(
        dict.fromkeys(
            [urlparse(u).hostname for u in urls if urlparse(u).hostname]
            + ([str(payload["sender"]).split("@")[-1].lower()] if "@" in str(payload.get("sender", "")) else [])
            + [d.lower() for d in DOMAIN_REGEX.findall(blob)]
        )
    )
    if payload.get("domain") and str(payload["domain"]).lower() not in domains:
        domains.append(str(payload["domain"]).lower())

    hashes = list(dict.fromkeys(SHA256_REGEX.findall(blob)))
    if payload.get("sha256") and payload["sha256"] not in hashes:
        hashes.append(str(payload["sha256"]))

    return {"ips": ips, "domains": domains, "urls": urls, "hashes": hashes}


def tool_analyze_phishing_artifacts(payload: dict[str, Any], extracted_urls: list[str]) -> dict[str, Any]:
    """Inspect URL characteristics, brand typosquatting, and attachment metadata safely without visiting URLs."""
    url_details: list[dict[str, Any]] = []
    for u in extracted_urls[:10]:
        parsed = urlparse(u)
        host = (parsed.hostname or "").lower()
        typosquat_hits = [
            b for b in BRAND_LOOKALIKES if (b[:4] in host or "0" in host or "1" in host) and b not in host
        ]
        url_details.append(
            {
                "url": u,
                "host": host,
                "uses_https": parsed.scheme.lower() == "https",
                "length": len(u),
                "subdomain_count": max(0, host.count(".") - 1) if host else 0,
                "suspicious_typosquat": bool(typosquat_hits),
                "matched_brand_patterns": typosquat_hits,
            }
        )

    attachments_raw = payload.get("attachments") or []
    if payload.get("filename"):
        attachments_raw = [{"filename": payload["filename"], "sha256": payload.get("sha256", "")}] + list(attachments_raw)

    att_meta: list[dict[str, Any]] = []
    for item in attachments_raw[:10]:
        fname = item.get("filename", "") if isinstance(item, dict) else str(item)
        lower_f = fname.lower().strip()
        parts = lower_f.split(".")
        ext = f".{parts[-1]}" if len(parts) > 1 else ""
        double_ext = len(parts) >= 3 and parts[-2] in {"pdf", "doc", "docx", "xls", "txt"}
        att_meta.append(
            {
                "filename": fname,
                "extension": ext,
                "double_extension": double_ext,
                "risky_extension": ext in RISKY_ATTACHMENT_EXTS,
                "sha256": item.get("sha256", "") if isinstance(item, dict) else "",
                "inspection_mode": "metadata_only_non_executing",
            }
        )

    return {"url_characteristics": url_details, "attachment_metadata": att_meta}


def tool_correlate_threat_intel(
    db: Session,
    candidates: list[tuple[str, str]],
    *,
    query_external: bool = False,
) -> dict[str, Any]:
    matched: list[dict[str, Any]] = []
    external_findings: list[dict[str, Any]] = []
    unavailable: set[str] = set()
    sources: set[str] = set()

    for ioc_type, val in candidates[:12]:
        res = threat_intel_hub.lookup_indicator(
            db,
            ioc_type=ioc_type,
            value=val,
            query_external=query_external,
        )
        for rec in res.get("local_records", []):
            matched.append(
                {
                    "indicator": rec["indicator_value"],
                    "type": rec["indicator_type"],
                    "classification": rec["classification"],
                    "severity": rec["severity"],
                    "confidence": rec["confidence"],
                    "source_type": rec["source_type"],
                    "source_name": rec["source_name"],
                }
            )
            sources.add(rec["source_type"])
        for ext in res.get("external_results", []):
            external_findings.append({"indicator": val, "type": ioc_type, **ext})
            sources.add("verified_external")
        for u in res.get("unavailable_providers", []):
            unavailable.add(u)

    return {
        "matched_indicators": matched,
        "external_findings": external_findings,
        "unavailable_providers": sorted(unavailable),
        "sources": sorted(sources),
    }


def tool_correlate_internal_telemetry(
    db: Session,
    *,
    ips: list[str],
    domains: list[str],
    hashes: list[str],
    user_identifier: str = "",
    actor_user_id: Optional[int] = None,
) -> dict[str, Any]:
    correlated_events: list[dict[str, Any]] = []
    if ips or user_identifier:
        filters = []
        if ips:
            filters.append(SecurityEvent.source_ip.in_(ips))
        if user_identifier:
            filters.append(SecurityEvent.user_identifier == user_identifier)
        rows = (
            db.query(SecurityEvent)
            .filter(or_(*filters))
            .order_by(SecurityEvent.detected_at.desc())
            .limit(8)
            .all()
        )
        for ev in rows:
            correlated_events.append(
                {
                    "event_code": ev.event_code,
                    "type": ev.event_type,
                    "severity": ev.severity,
                    "source_origin": ev.source_origin,
                    "title": ev.title,
                }
            )

    # Query controlled investigation memory honoring access control & retention expiry
    now = datetime.now(timezone.utc)
    mem_q = db.query(InvestigationMemory).filter(
        or_(InvestigationMemory.expires_at.is_(None), InvestigationMemory.expires_at > now)
    )
    if actor_user_id is not None:
        mem_q = mem_q.filter(
            or_(InvestigationMemory.scope == "shared_soc", InvestigationMemory.user_id == actor_user_id)
        )
    else:
        mem_q = mem_q.filter(InvestigationMemory.scope == "shared_soc")

    all_iocs = ips + domains + hashes
    memory_hits: list[dict[str, Any]] = []
    if all_iocs:
        for mem in mem_q.filter(InvestigationMemory.indicator_value.in_(all_iocs)).limit(5).all():
            memory_hits.append(
                {
                    "indicator": mem.indicator_value,
                    "summary": mem.summary,
                    "scope": mem.scope,
                    "created_at": mem.created_at.isoformat(),
                }
            )

    return {"correlated_events": correlated_events, "memory_hits": memory_hits}


def tool_map_mitre_attack(
    trigger_type: str,
    *,
    phish_out: dict[str, Any],
    det_out: dict[str, Any],
    ml_result: dict[str, Any],
) -> list[dict[str, Any]]:
    """Map strictly observed evidence to MITRE ATT&CK techniques without fabricating stages."""
    kb_path = settings.base_dir / "app" / "ml" / "datasets" / "vulnerability_kb.json"
    kb = {}
    if kb_path.exists():
        kb = {t["technique_id"]: t for t in json.loads(kb_path.read_text(encoding="utf-8")).get("mitre_attack", [])}

    observed_ids: list[str] = []
    if trigger_type == "phishing":
        if det_out.get("extracted_urls") or phish_out.get("extracted_urls"):
            observed_ids.append("T1566.002")
        if phish_out.get("attachment_metadata"):
            observed_ids.append("T1566.001")
        if not observed_ids:
            observed_ids.append("T1566.002")
    elif trigger_type == "intrusion":
        observed_ids.append("T1110")
        if ml_result.get("prediction") == "anomalous":
            observed_ids.append("T1078")
    elif trigger_type == "malware":
        observed_ids.append("T1027")
        strings = " ".join(ml_result.get("matched_strings", [])).lower()
        if "powershell" in strings or "invoke-expression" in strings:
            observed_ids.append("T1059.001")
    elif det_out.get("extracted_urls") or det_out.get("extracted_ips"):
        observed_ids.append("T1071.001")

    mapped = []
    for tid in dict.fromkeys(observed_ids):
        if tid in kb:
            mapped.append(kb[tid])
    return mapped


def tool_calculate_explainable_risk(
    db: Session,
    *,
    trigger_type: str,
    phish_out: dict[str, Any],
    ti_out: dict[str, Any],
    inv_out: dict[str, Any],
    ml_result: dict[str, Any],
    asset_id: Optional[int],
    verification: dict[str, Any],
) -> dict[str, Any]:
    factors: list[str] = []
    uncertainty_notes: list[str] = []
    ml_component = 20.0
    ti_component = 0.0
    asset_component = 0.0
    correlation_component = 0.0
    base_conf = 0.55

    if phish_out and phish_out.get("ml_prediction"):
        prob = float(phish_out["ml_prediction"].get("probability", 0.5))
        ml_component = round(prob * 60.0, 1)
        base_conf = max(base_conf, prob)
        factors.append(f"Phishing ML probability {round(prob * 100, 1)}% (+{ml_component})")
        if phish_out.get("domain_mismatch"):
            ml_component += 8.0
            factors.append("Sender/Reply-To domain mismatch (+8.0)")
    elif ml_result:
        ml_score = float(ml_result.get("risk_score", 45.0))
        ml_component = round(ml_score * 0.58, 1)
        base_conf = max(base_conf, float(ml_result.get("probability") or ml_result.get("anomaly_score") or 0.65))
        factors.append(f"ML classifier score {ml_score}/100 (+{ml_component})")
    else:
        uncertainty_notes.append("No ML classification artifact available for this payload.")

    matched = ti_out.get("matched_indicators", [])
    ext_hits = [e for e in ti_out.get("external_findings", []) if e.get("reputation") in {"malicious", "suspicious"}]
    if ext_hits:
        ti_component = min(22.0, len(ext_hits) * 11.0)
        base_conf = max(base_conf, 0.88)
        factors.append(f"{len(ext_hits)} verified external TI hit(s) (+{ti_component})")
    elif matched:
        ti_component = min(16.0, len(matched) * 8.0)
        base_conf = max(base_conf, 0.78)
        factors.append(f"{len(matched)} persisted IOC match(es) (+{ti_component})")

    if asset_id:
        asset = db.query(Asset).filter(Asset.id == asset_id).first()
        if asset:
            crit_pts = {"critical": 12.0, "high": 8.0, "medium": 4.0, "low": 1.0}.get(asset.criticality, 3.0)
            exp_pts = 4.0 if asset.exposure_level == "external" else 0.0
            asset_component = crit_pts + exp_pts
            factors.append(f"Asset {asset.asset_code} criticality={asset.criticality} (+{asset_component})")

    corr_cnt = len(inv_out.get("correlated_events", []))
    if corr_cnt > 1:
        correlation_component = min(8.0, corr_cnt * 2.0)
        factors.append(f"{corr_cnt} correlated historical telemetry events (+{correlation_component})")

    conflicts = verification.get("conflicts_detected", [])
    missing = verification.get("missing_evidence", [])
    if conflicts:
        base_conf = max(0.35, base_conf - 0.18)
        uncertainty_notes.extend(conflicts)
    if missing:
        uncertainty_notes.extend(missing)

    raw_total = ml_component + ti_component + asset_component + correlation_component
    final_score = round(min(99.5, max(5.0, raw_total)), 1)

    if final_score >= 82:
        severity = "critical"
    elif final_score >= 62:
        severity = "high"
    elif final_score >= 38:
        severity = "medium"
    else:
        severity = "low"

    has_real_evidence = bool(matched or ext_hits or ml_result or phish_out.get("domain_mismatch") or corr_cnt)
    conf_cat = calibrate_confidence(base_conf, has_evidence=has_real_evidence, conflict=bool(conflicts))

    return {
        "risk_score": final_score,
        "severity": severity,
        "confidence": round(min(0.99, base_conf), 3),
        "confidence_category": conf_cat,
        "scoring_factors": factors,
        "uncertainty_notes": uncertainty_notes,
        "risk_breakdown": {
            "ml_component": ml_component,
            "threat_intel_component": ti_component,
            "asset_criticality_exposure": asset_component,
            "correlation_component": correlation_component,
            "total_score": final_score,
            "methodology": "Weighted composite (ML 60% + ThreatIntel 22% + Asset/Exposure 16% + Correlation 8%, capped 99.5)",
        },
    }
