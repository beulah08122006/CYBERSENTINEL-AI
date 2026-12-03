import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from sqlalchemy import or_
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.models import (
    AgentFinding,
    Asset,
    Incident,
    InvestigationLog,
    ResponseAction,
    SecurityEvent,
    ThreatIndicator,
)

settings = get_settings()


def _load_vuln_kb() -> dict[str, Any]:
    kb_path = settings.base_dir / "app" / "ml" / "datasets" / "vulnerability_kb.json"
    if not kb_path.exists():
        return {"mitre_attack": [], "cisa_kev_catalog": []}
    return json.loads(kb_path.read_text(encoding="utf-8"))


def execute_threat_hunt(
    db: Session,
    *,
    indicator: Optional[str] = None,
    asset_query: Optional[str] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    source_origin: Optional[str] = None,
    hours_back: int = 168,
) -> dict[str, Any]:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=max(1, hours_back))

    ev_q = db.query(SecurityEvent).filter(SecurityEvent.detected_at >= cutoff)
    if severity:
        ev_q = ev_q.filter(SecurityEvent.severity == severity.lower())
    if category:
        ev_q = ev_q.filter(SecurityEvent.event_type == category.lower())
    if source_origin:
        ev_q = ev_q.filter(SecurityEvent.source_origin == source_origin.lower())
    if indicator:
        term = indicator.strip()
        ev_q = ev_q.filter(
            or_(
                SecurityEvent.source_ip.contains(term),
                SecurityEvent.destination_ip.contains(term),
                SecurityEvent.title.contains(term),
                SecurityEvent.user_identifier.contains(term),
            )
        )
    if asset_query:
        aq = asset_query.strip()
        matching_assets = db.query(Asset).filter(
            or_(Asset.asset_code.contains(aq.upper()), Asset.hostname.contains(aq), Asset.ip_address.contains(aq))
        ).all()
        asset_ids = [a.id for a in matching_assets]
        if asset_ids:
            ev_q = ev_q.filter(SecurityEvent.asset_id.in_(asset_ids))
        else:
            ev_q = ev_q.filter(SecurityEvent.id == -1)

    events = ev_q.order_by(SecurityEvent.detected_at.desc()).limit(50).all()

    ioc_q = db.query(ThreatIndicator)
    if indicator:
        ioc_q = ioc_q.filter(ThreatIndicator.indicator_value.contains(indicator.strip()))
    if severity:
        ioc_q = ioc_q.filter(ThreatIndicator.severity == severity.lower())
    iocs = ioc_q.order_by(ThreatIndicator.last_seen_at.desc()).limit(30).all()

    inc_q = db.query(Incident)
    if severity:
        inc_q = inc_q.filter(Incident.severity == severity.lower())
    if indicator:
        inc_q = inc_q.filter(or_(Incident.title.contains(indicator.strip()), Incident.description.contains(indicator.strip())))
    incidents = inc_q.order_by(Incident.risk_score.desc()).limit(20).all()

    return {
        "query_summary": {
            "indicator": indicator,
            "asset_query": asset_query,
            "severity": severity,
            "category": category,
            "source_origin": source_origin,
            "hours_back": hours_back,
        },
        "matched_events": [
            {
                "event_code": e.event_code,
                "event_type": e.event_type,
                "source_origin": e.source_origin,
                "source_ip": e.source_ip,
                "destination_ip": e.destination_ip,
                "user_identifier": e.user_identifier,
                "severity": e.severity,
                "title": e.title,
                "detected_at": e.detected_at.isoformat(),
            }
            for e in events
        ],
        "matched_indicators": [
            {
                "indicator_value": i.indicator_value,
                "indicator_type": i.indicator_type,
                "classification": i.classification,
                "severity": i.severity,
                "source_type": i.source_type,
                "is_blocked": i.is_blocked,
            }
            for i in iocs
        ],
        "matched_incidents": [
            {
                "incident_code": inc.incident_code,
                "title": inc.title,
                "severity": inc.severity,
                "status": inc.status,
                "risk_score": inc.risk_score,
            }
            for inc in incidents
        ],
    }


def build_ioc_relationship_graph(db: Session, incident_code: Optional[str] = None) -> dict[str, Any]:
    """Build unified graph strictly from persisted IOC, Incident, Asset, Alert, and MITRE relationships."""
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    inc_q = db.query(Incident)
    if incident_code:
        inc_q = inc_q.filter(Incident.incident_code == incident_code.upper())
    incidents = inc_q.order_by(Incident.risk_score.desc()).limit(6).all()

    for idx, inc in enumerate(incidents):
        inc_nid = f"inc-{inc.incident_code}"
        nodes[inc_nid] = {
            "id": inc_nid,
            "kind": "incident",
            "label": f"{inc.incident_code} ({inc.severity.upper()})",
            "sublabel": inc.title[:42],
            "severity": inc.severity,
            "position": {"x": 340, "y": 40 + idx * 140},
        }

        if inc.affected_asset_id:
            ast = db.query(Asset).filter(Asset.id == inc.affected_asset_id).first()
            if ast:
                ast_nid = f"ast-{ast.asset_code}"
                if ast_nid not in nodes:
                    nodes[ast_nid] = {
                        "id": ast_nid,
                        "kind": "asset",
                        "label": f"{ast.asset_code}: {ast.name[:24]}",
                        "sublabel": ast.ip_address,
                        "severity": ast.criticality,
                        "position": {"x": 660, "y": 40 + idx * 140},
                    }
                edges.append({"id": f"e-{inc_nid}-{ast_nid}", "source": inc_nid, "target": ast_nid, "label": "targets"})

        if inc.source_event_id:
            ev = db.query(SecurityEvent).filter(SecurityEvent.id == inc.source_event_id).first()
            if ev:
                ev_nid = f"ev-{ev.event_code}"
                if ev_nid not in nodes:
                    nodes[ev_nid] = {
                        "id": ev_nid,
                        "kind": "alert",
                        "label": ev.event_code,
                        "sublabel": ev.event_type.upper(),
                        "severity": ev.severity,
                        "position": {"x": 40, "y": 40 + idx * 140},
                    }
                edges.append({"id": f"e-{ev_nid}-{inc_nid}", "source": ev_nid, "target": inc_nid, "label": "triggered"})

        for t_idx, tech in enumerate((inc.mitre_techniques_json or [])[:3]):
            tid = tech.get("technique_id")
            if tid:
                t_nid = f"mitre-{tid}"
                if t_nid not in nodes:
                    nodes[t_nid] = {
                        "id": t_nid,
                        "kind": "mitre_technique",
                        "label": f"{tid}: {tech.get('name', '')[:24]}",
                        "sublabel": tech.get("tactic", "ATT&CK"),
                        "severity": "medium",
                        "position": {"x": 960, "y": 40 + len(nodes) * 35},
                    }
                edges.append({"id": f"e-{inc_nid}-{t_nid}", "source": inc_nid, "target": t_nid, "label": "observed_technique"})

        iocs = db.query(ThreatIndicator).filter(ThreatIndicator.related_incident_id == inc.id).limit(4).all()
        for j, ioc in enumerate(iocs):
            ioc_nid = f"ioc-{ioc.id}"
            if ioc_nid not in nodes:
                nodes[ioc_nid] = {
                    "id": ioc_nid,
                    "kind": ioc.indicator_type,
                    "label": f"[{ioc.indicator_type.upper()}] {ioc.indicator_value[:28]}",
                    "sublabel": ioc.source_type,
                    "severity": ioc.severity,
                    "position": {"x": 40, "y": 95 + idx * 140 + j * 55},
                }
            edges.append({"id": f"e-{ioc_nid}-{inc_nid}", "source": ioc_nid, "target": inc_nid, "label": "linked_ioc"})

    return {"nodes": list(nodes.values()), "edges": edges}


def reconstruct_attack_chain(db: Session, incident_code: str) -> Optional[dict[str, Any]]:
    inc = db.query(Incident).filter(Incident.incident_code == incident_code.upper()).first()
    if not inc:
        return None
    asset = db.query(Asset).filter(Asset.id == inc.affected_asset_id).first() if inc.affected_asset_id else None
    src_ev = db.query(SecurityEvent).filter(SecurityEvent.id == inc.source_event_id).first() if inc.source_event_id else None
    logs = (
        db.query(InvestigationLog)
        .filter(InvestigationLog.incident_id == inc.id)
        .order_by(InvestigationLog.event_timestamp.asc())
        .all()
    )
    findings = db.query(AgentFinding).filter(AgentFinding.incident_id == inc.id).all()

    return {
        "incident_code": inc.incident_code,
        "title": inc.title,
        "severity": inc.severity,
        "confidence": inc.confidence_score,
        "initial_activity": {
            "event_code": src_ev.event_code,
            "title": src_ev.title,
            "source_ip": src_ev.source_ip,
            "detected_at": src_ev.detected_at.isoformat(),
        }
        if src_ev
        else None,
        "affected_asset": {
            "asset_code": asset.asset_code,
            "name": asset.name,
            "hostname": asset.hostname,
            "criticality": asset.criticality,
        }
        if asset
        else None,
        "observed_techniques": inc.mitre_techniques_json or [],
        "attack_sequence": inc.attack_sequence_json or [],
        "evidence": [
            {
                "evidence_id": f.evidence_id,
                "agent": f.agent_name,
                "title": f.title,
                "confidence_category": f.confidence_category,
                "verification_status": f.verification_status,
            }
            for f in findings
        ],
        "timeline": [
            {
                "entry_type": l.entry_type,
                "title": l.title,
                "details": l.details,
                "timestamp": l.event_timestamp.isoformat(),
            }
            for l in logs
        ],
        "risk_breakdown": inc.risk_breakdown_json
        or {
            "total_score": inc.risk_score,
            "methodology": "Composite weighted risk score persisted on incident record.",
        },
    }


def compute_predictive_analytics(db: Session) -> dict[str, Any]:
    """Compute honest trend estimates from persisted historical events (clearly labeled as estimates)."""
    events = db.query(SecurityEvent).order_by(SecurityEvent.detected_at.desc()).all()
    if len(events) < 3:
        return {
            "is_estimate": True,
            "status": "insufficient_data",
            "disclaimer": "Insufficient historical telemetry (<3 events) to compute reliable trend estimates.",
            "trends": [],
        }

    now = datetime.now(timezone.utc)
    recent_cutoff = now - timedelta(hours=24)
    recent_counts: Counter = Counter()
    prior_counts: Counter = Counter()
    ip_counts: Counter = Counter()

    for ev in events:
        dt = ev.detected_at if ev.detected_at.tzinfo else ev.detected_at.replace(tzinfo=timezone.utc)
        if dt >= recent_cutoff:
            recent_counts[ev.event_type] += 1
        else:
            prior_counts[ev.event_type] += 1
        if ev.source_ip:
            ip_counts[ev.source_ip] += 1

    trends = []
    for cat in sorted(set(recent_counts.keys()) | set(prior_counts.keys())):
        rec = recent_counts[cat]
        pri = prior_counts[cat]
        direction = "increasing" if rec > pri else ("stable" if rec == pri else "decreasing")
        trends.append(
            {
                "category": cat,
                "last_24h_count": rec,
                "prior_window_count": pri,
                "estimated_direction": direction,
                "is_estimate": True,
            }
        )

    emerging_ips = [
        {"ip": ip, "event_count": cnt, "note": "Repeated source IP estimate — verify via Threat Intel"}
        for ip, cnt in ip_counts.most_common(5)
        if cnt >= 2
    ]

    return {
        "is_estimate": True,
        "status": "estimated",
        "disclaimer": "Predictive estimates reflect historical telemetry shifts only and are NOT confirmed attacks.",
        "total_events_analyzed": len(events),
        "trends": trends,
        "repeated_source_ips": emerging_ips,
    }


def prioritize_asset_vulnerabilities(db: Session) -> dict[str, Any]:
    """Match CISA KEV / NVD entries strictly against actual Asset OS/software inventory."""
    kb = _load_vuln_kb()
    catalog = kb.get("cisa_kev_catalog", [])
    assets = db.query(Asset).all()

    matches: list[dict[str, Any]] = []
    for ast in assets:
        os_lower = (ast.os_platform or "").lower()
        stack_str = json.dumps(ast.software_stack_json or []).lower()
        combined = f"{os_lower} {stack_str}"

        for vuln in catalog:
            os_tokens = [t.lower() for t in vuln.get("os_match", [])]
            matched_tokens = [t for t in os_tokens if t in combined]
            if not matched_tokens:
                continue

            crit_weight = {"critical": 25, "high": 18, "medium": 10, "low": 4}.get(ast.criticality, 8)
            kev_bonus = 20 if vuln.get("cisa_kev") else 0
            exp_bonus = 10 if ast.exposure_level == "external" else 0
            priority_score = round(min(100.0, vuln.get("cvss_score", 7.0) * 5.0 + crit_weight + kev_bonus + exp_bonus), 1)
            matches.append(
                {
                    "asset_code": ast.asset_code,
                    "asset_name": ast.name,
                    "os_platform": ast.os_platform,
                    "asset_criticality": ast.criticality,
                    "cve_id": vuln["cve_id"],
                    "product": vuln["product"],
                    "cvss_score": vuln["cvss_score"],
                    "cisa_kev": vuln["cisa_kev"],
                    "exploit_available": vuln["exploit_available"],
                    "matched_inventory_token": matched_tokens[0],
                    "priority_score": priority_score,
                    "summary": vuln["summary"],
                    "remediation": vuln["remediation"],
                }
            )

    matches.sort(key=lambda x: x["priority_score"], reverse=True)
    return {
        "inventory_grounded": True,
        "note": "Vulnerabilities are surfaced strictly where Asset OS/software inventory matches CVE target metadata.",
        "prioritized_vulnerabilities": matches,
    }
