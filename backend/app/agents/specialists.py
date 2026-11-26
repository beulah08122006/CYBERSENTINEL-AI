import re
import time
from typing import Any, Callable
from urllib.parse import urlparse
from sqlalchemy.orm import Session
from app.agents.schemas import (
    CyberSentinelState,
    DetectionOutput,
    InvestigationOutput,
    PhishingOutput,
    ResponseOutput,
    RiskAssessmentOutput,
    ThreatIntelOutput,
)
from app.ml.services.ml_engine import ml_engine
from app.models import Asset, Incident, SecurityEvent, ThreatIndicator

IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_REGEX = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
SHA256_REGEX = re.compile(r"\b[a-fA-F0-9]{64}\b")


def _execute_with_retry(
    agent_name: str,
    agent_role: str,
    assigned_task: str,
    fn: Callable[[], dict[str, Any]],
    max_retries: int = 2,
) -> tuple[dict[str, Any], dict[str, Any], list[str], int]:
    start = time.perf_counter()
    last_err = None
    attempts = 0
    for attempt in range(max_retries + 1):
        attempts = attempt
        try:
            res = fn()
            dur_ms = max(12, int((time.perf_counter() - start) * 1000))
            trace = {
                "agent_name": agent_name,
                "agent_role": agent_role,
                "status": "completed",
                "assigned_task": assigned_task,
                "duration_ms": dur_ms,
                "summary": res.get("summary", "Completed"),
                "output": res,
            }
            return res, trace, [], attempts
        except Exception as exc:
            last_err = str(exc)
    dur_ms = max(12, int((time.perf_counter() - start) * 1000))
    trace = {
        "agent_name": agent_name,
        "agent_role": agent_role,
        "status": "failed",
        "assigned_task": assigned_task,
        "duration_ms": dur_ms,
        "summary": f"Execution failed after {max_retries + 1} attempts: {last_err}",
        "error": last_err,
    }
    return {}, trace, [f"{agent_name}: {last_err}"], attempts


def central_orchestrator_entry(state: CyberSentinelState) -> dict[str, Any]:
    trigger = state.get("trigger_type", "general")
    payload = state.get("payload") or {}
    targets = ["threat_intel_agent"]
    if trigger == "phishing" or "email_body" in payload or "subject" in payload:
        targets = ["phishing_agent", "threat_intel_agent"]

    trace = {
        "agent_name": "central_orchestrator",
        "agent_role": "Central Orchestrator",
        "status": "completed",
        "assigned_task": f"Route {trigger} investigation workflow",
        "duration_ms": 18,
        "summary": f"Orchestrator scheduled pipeline targets: {', '.join(targets)}",
        "output": {"route_targets": targets, "trigger_type": trigger},
    }
    return {"route_targets": targets, "agent_traces": [trace]}


def detection_agent_node(state: CyberSentinelState) -> dict[str, Any]:
    payload = state.get("payload") or {}
    trigger = state.get("trigger_type", "general")

    def _run() -> dict[str, Any]:
        blob = " ".join(str(v) for v in payload.values())
        ips = list(dict.fromkeys(IP_REGEX.findall(blob)))
        if payload.get("source_ip") and payload["source_ip"] not in ips:
            ips.append(payload["source_ip"])
        urls = list(dict.fromkeys(list(payload.get("urls") or []) + URL_REGEX.findall(blob)))
        domains = list(
            dict.fromkeys(
                [urlparse(u).hostname for u in urls if urlparse(u).hostname]
                + ([payload["sender"].split("@")[-1]] if "@" in str(payload.get("sender", "")) else [])
            )
        )
        hashes = list(dict.fromkeys(SHA256_REGEX.findall(blob)))
        if payload.get("sha256") and payload["sha256"] not in hashes:
            hashes.append(payload["sha256"])

        patterns: list[str] = []
        if trigger == "phishing":
            patterns.append("Inbound email inspection triggered")
        elif trigger == "intrusion":
            patterns.append("Authentication telemetry anomaly check")
        elif trigger == "malware":
            patterns.append("Static binary metadata triage (non-executing)")
        else:
            patterns.append("General security event triage")

        if ips:
            patterns.append(f"Extracted {len(ips)} IP indicator(s)")
        if urls:
            patterns.append(f"Extracted {len(urls)} URL(s)")
        if hashes:
            patterns.append(f"Extracted {len(hashes)} SHA-256 hash(es)")

        priority = "high" if (trigger == "phishing" or payload.get("failed_login_freq", 0) >= 5) else "medium"
        out = DetectionOutput(
            category=trigger,
            priority=priority,
            extracted_ips=ips,
            extracted_domains=domains,
            extracted_urls=urls,
            extracted_hashes=hashes,
            suspicious_patterns=patterns,
            summary=f"Classified as {trigger} ({priority} priority); extracted {len(ips)} IPs, {len(domains)} domains, {len(urls)} URLs, {len(hashes)} hashes.",
        )
        return out.model_dump()

    res, trace, errs, retries = _execute_with_retry(
        "detection_agent",
        "Detection Agent",
        "Classify incoming security event and extract initial indicators",
        _run,
    )
    finding = {
        "agent_name": "detection_agent",
        "finding_type": "event_classification",
        "severity": res.get("priority", "medium"),
        "confidence": 0.86,
        "title": f"Event Classified: {res.get('category', trigger).upper()}",
        "summary": res.get("summary", ""),
        "evidence_json": res,
    }
    return {
        "detection_output": res,
        "agent_traces": [trace],
        "findings_buffer": [finding] if res else [],
        "errors": errs,
        "retry_counts": {"detection_agent": retries},
    }


def phishing_agent_node(state: CyberSentinelState) -> dict[str, Any]:
    payload = state.get("payload") or {}

    def _run() -> dict[str, Any]:
        sender = str(payload.get("sender", ""))
        reply_to = str(payload.get("reply_to", sender))
        subject = str(payload.get("subject", ""))
        body = str(payload.get("email_body", payload.get("body", "")))
        urls = list(payload.get("urls") or [])

        ml_pred = state.get("ml_result") or ml_engine.predict_phishing(
            sender=sender, reply_to=reply_to, subject=subject, body=body, urls=urls
        )

        social_markers = [
            f"Keyword trigger: '{kw}'" for kw in ml_pred.get("keyword_hits", [])[:6]
        ]
        if ml_pred.get("domain_mismatch"):
            social_markers.append("Sender domain mismatches Reply-To domain")
        if ml_pred.get("extracted_urls") and not ml_pred.get("feature_values", {}).get("has_https", 1):
            social_markers.append("Credential/action link lacks HTTPS encryption")

        sender_dom = sender.split("@")[-1].lower() if "@" in sender else ""
        reply_dom = reply_to.split("@")[-1].lower() if "@" in reply_to else sender_dom

        prob_pct = round(float(ml_pred.get("probability", 0.5)) * 100, 1)
        out = PhishingOutput(
            sender_domain=sender_dom,
            reply_domain=reply_dom,
            domain_mismatch=bool(ml_pred.get("domain_mismatch")),
            extracted_urls=ml_pred.get("extracted_urls", []),
            social_engineering_indicators=social_markers,
            ml_prediction=ml_pred,
            summary=(
                f"Phishing ML ({ml_pred.get('prediction_source')}): {ml_pred.get('prediction', 'unknown').upper()} "
                f"at {prob_pct}% probability; {len(social_markers)} social-engineering indicator(s)."
            ),
        )
        return out.model_dump()

    res, trace, errs, retries = _execute_with_retry(
        "phishing_agent",
        "Phishing Analysis Agent",
        "Analyze email headers, domain mismatch, URLs, and Random Forest phishing prediction",
        _run,
    )
    prob = float(res.get("ml_prediction", {}).get("probability", 0.5))
    finding = {
        "agent_name": "phishing_agent",
        "finding_type": "phishing_analysis",
        "severity": "critical" if prob >= 0.8 else ("high" if prob >= 0.5 else "low"),
        "confidence": prob,
        "title": "Phishing Header, URL & ML Analysis",
        "summary": res.get("summary", ""),
        "evidence_json": res,
    }
    return {
        "phishing_output": res,
        "agent_traces": [trace],
        "findings_buffer": [finding] if res else [],
        "errors": errs,
        "retry_counts": {"phishing_agent": retries},
    }


def make_threat_intel_node(db: Session):
    def threat_intel_agent_node(state: CyberSentinelState) -> dict[str, Any]:
        det = state.get("detection_output") or {}
        payload = state.get("payload") or {}

        def _run() -> dict[str, Any]:
            candidates: list[tuple[str, str]] = []
            for ip in det.get("extracted_ips", []):
                candidates.append(("ip", ip))
            for dom in det.get("extracted_domains", []):
                candidates.append(("domain", dom))
            for url in det.get("extracted_urls", []):
                candidates.append(("url", url))
            for h in det.get("extracted_hashes", []):
                candidates.append(("sha256", h))

            matched: list[dict[str, Any]] = []
            new_iocs: list[dict[str, Any]] = []
            sources: set[str] = set()

            for ioc_type, val in candidates:
                existing = (
                    db.query(ThreatIndicator)
                    .filter(ThreatIndicator.indicator_value == val)
                    .first()
                )
                if existing:
                    matched.append(
                        {
                            "indicator": val,
                            "type": existing.indicator_type,
                            "classification": existing.classification,
                            "severity": existing.severity,
                            "confidence": existing.confidence,
                            "source_type": existing.source_type,
                            "source_name": existing.source_name,
                        }
                    )
                    sources.add(existing.source_type)
                else:
                    # Enrich new indicator transparently labeled as internal_telemetry / simulated_intel
                    suspicious = (
                        any(ch.isdigit() for ch in val) and ioc_type == "domain"
                    ) or val.startswith("http://") or ioc_type == "sha256" or payload.get("failed_login_freq", 0) >= 8
                    new_iocs.append(
                        {
                            "indicator": val,
                            "type": ioc_type,
                            "classification": "Suspicious Observable" if suspicious else "Observed Artifact",
                            "severity": "high" if suspicious else "medium",
                            "confidence": 0.78 if suspicious else 0.55,
                            "source_type": "internal_telemetry",
                            "source_name": "Threat Intelligence Agent",
                        }
                    )
                    sources.add("internal_telemetry")

            out = ThreatIntelOutput(
                matched_indicators=matched,
                new_indicators=new_iocs,
                intelligence_sources=sorted(sources) if sources else ["internal_telemetry"],
                summary=f"Correlated {len(candidates)} IOC(s): {len(matched)} matched known threat DB, {len(new_iocs)} newly cataloged.",
            )
            return out.model_dump()

        res, trace, errs, retries = _execute_with_retry(
            "threat_intel_agent",
            "Threat Intelligence Agent",
            "Correlate IPs, domains, URLs, and hashes against Threat Intelligence database",
            _run,
        )
        matched_cnt = len(res.get("matched_indicators", []))
        finding = {
            "agent_name": "threat_intel_agent",
            "finding_type": "threat_intel_enrichment",
            "severity": "high" if matched_cnt > 0 else "medium",
            "confidence": 0.88 if matched_cnt > 0 else 0.72,
            "title": f"IOC Enrichment ({matched_cnt} known match(es))",
            "summary": res.get("summary", ""),
            "evidence_json": res,
        }
        return {
            "threat_intel_output": res,
            "agent_traces": [trace],
            "findings_buffer": [finding] if res else [],
            "errors": errs,
            "retry_counts": {"threat_intel_agent": retries},
        }

    return threat_intel_agent_node


def make_investigation_node(db: Session):
    def investigation_agent_node(state: CyberSentinelState) -> dict[str, Any]:
        det = state.get("detection_output") or {}
        phish = state.get("phishing_output") or {}
        ti = state.get("threat_intel_output") or {}
        payload = state.get("payload") or {}

        def _run() -> dict[str, Any]:
            correlated: list[dict[str, Any]] = []
            ips = det.get("extracted_ips", [])
            if ips:
                related_events = (
                    db.query(SecurityEvent)
                    .filter(SecurityEvent.source_ip.in_(ips))
                    .order_by(SecurityEvent.detected_at.desc())
                    .limit(5)
                    .all()
                )
                for ev in related_events:
                    correlated.append(
                        {
                            "event_code": ev.event_code,
                            "type": ev.event_type,
                            "severity": ev.severity,
                            "title": ev.title,
                        }
                    )

            timeline = [
                {
                    "stage": "Initial Detection",
                    "detail": det.get("summary", "Event ingested by Detection Agent"),
                }
            ]
            if phish:
                timeline.append({"stage": "Phishing Inspection", "detail": phish.get("summary", "")})
            if ti:
                timeline.append({"stage": "Threat Intel Enrichment", "detail": ti.get("summary", "")})

            attack_seq = [
                {"step": 1, "stage": "Ingress / Trigger", "detail": f"Trigger type: {state.get('trigger_type', 'general')}"},
                {
                    "step": 2,
                    "stage": "Indicator Extraction",
                    "detail": f"Observables: {', '.join(det.get('extracted_ips', []) + det.get('extracted_domains', [])) or 'N/A'}",
                },
                {
                    "step": 3,
                    "stage": "Target Context",
                    "detail": f"Target user/host: {payload.get('recipient') or payload.get('user_identifier') or payload.get('hostname') or 'Corporate Asset'}",
                },
            ]

            out = InvestigationOutput(
                correlated_events=correlated,
                timeline=timeline,
                attack_sequence=attack_seq,
                summary=f"Constructed {len(timeline)}-stage timeline and correlated {len(correlated)} prior security event(s).",
            )
            return out.model_dump()

        res, trace, errs, retries = _execute_with_retry(
            "investigation_agent",
            "Investigation Agent",
            "Correlate historical events, construct attack timeline, and assemble evidence",
            _run,
        )
        finding = {
            "agent_name": "investigation_agent",
            "finding_type": "investigation_correlation",
            "severity": "medium",
            "confidence": 0.85,
            "title": "Evidence Timeline & Attack Sequence Reconstructed",
            "summary": res.get("summary", ""),
            "evidence_json": res,
        }
        return {
            "investigation_output": res,
            "agent_traces": [trace],
            "findings_buffer": [finding] if res else [],
            "errors": errs,
            "retry_counts": {"investigation_agent": retries},
        }

    return investigation_agent_node


def make_risk_assessment_node(db: Session):
    def risk_assessment_agent_node(state: CyberSentinelState) -> dict[str, Any]:
        phish = state.get("phishing_output") or {}
        ti = state.get("threat_intel_output") or {}
        ml_res = state.get("ml_result") or {}
        asset_id = state.get("asset_id")

        def _run() -> dict[str, Any]:
            factors: list[str] = []
            base_score = 35.0
            confidence = 0.72

            if phish and phish.get("ml_prediction"):
                prob = float(phish["ml_prediction"].get("probability", 0.5))
                base_score = max(base_score, prob * 85.0)
                confidence = max(confidence, prob)
                factors.append(f"Phishing ML probability {round(prob * 100, 1)}%")
                if phish.get("domain_mismatch"):
                    base_score += 8.0
                    factors.append("Sender/Reply-To domain mismatch (+8)")
            elif ml_res:
                ml_score = float(ml_res.get("risk_score", 50.0))
                base_score = max(base_score, ml_score * 0.88)
                confidence = float(ml_res.get("probability") or ml_res.get("anomaly_score") or 0.75)
                factors.append(f"ML model score {ml_score}/100")

            matched = ti.get("matched_indicators", [])
            if matched:
                base_score += min(15.0, len(matched) * 7.5)
                factors.append(f"{len(matched)} known Threat Intel IOC match(es)")

            if asset_id:
                asset = db.query(Asset).filter(Asset.id == asset_id).first()
                if asset and asset.criticality in {"critical", "high"}:
                    base_score += 7.0
                    factors.append(f"Targeted {asset.criticality}-criticality asset ({asset.asset_code})")

            final_score = round(min(99.5, base_score), 1)
            if final_score >= 85:
                severity = "critical"
            elif final_score >= 65:
                severity = "high"
            elif final_score >= 40:
                severity = "medium"
            else:
                severity = "low"

            out = RiskAssessmentOutput(
                risk_score=final_score,
                severity=severity,
                confidence=round(min(0.99, confidence), 3),
                scoring_factors=factors,
                summary=f"Assessed risk score {final_score}/100 ({severity.upper()}) with {round(confidence * 100, 1)}% confidence.",
            )
            return out.model_dump()

        res, trace, errs, retries = _execute_with_retry(
            "risk_assessment_agent",
            "Risk Assessment Agent",
            "Evaluate impact, severity, prediction confidence, and scoring factors",
            _run,
        )
        finding = {
            "agent_name": "risk_assessment_agent",
            "finding_type": "risk_assessment",
            "severity": res.get("severity", "medium"),
            "confidence": float(res.get("confidence", 0.75)),
            "title": f"Risk Rating: {res.get('risk_score', 50)}/100 ({res.get('severity', 'medium').upper()})",
            "summary": res.get("summary", ""),
            "evidence_json": res,
        }
        return {
            "risk_output": res,
            "agent_traces": [trace],
            "findings_buffer": [finding] if res else [],
            "errors": errs,
            "retry_counts": {"risk_assessment_agent": retries},
        }

    return risk_assessment_agent_node


def response_agent_node(state: CyberSentinelState) -> dict[str, Any]:
    det = state.get("detection_output") or {}
    risk = state.get("risk_output") or {}
    payload = state.get("payload") or {}
    trigger = state.get("trigger_type", "general")

    def _run() -> dict[str, Any]:
        actions: list[dict[str, Any]] = []
        severity = risk.get("severity", "medium")
        domains = det.get("extracted_domains", [])
        ips = det.get("extracted_ips", [])

        if trigger == "phishing" and (domains or ips):
            target = ", ".join(domains[:2] + ips[:2])
            actions.append(
                {
                    "action_type": "block_domain_and_ip",
                    "target_resource": target,
                    "title": f"Block Phishing Domain/Relay ({target})",
                    "description": "Add extracted sender domain and relay IP to Secure Email/Web Gateway blocklist.",
                    "recommendation_reason": risk.get("summary", "High-risk phishing indicators detected."),
                    "risk_impact": severity,
                }
            )
            recipient = payload.get("recipient") or payload.get("user_identifier")
            if recipient:
                actions.append(
                    {
                        "action_type": "revoke_sessions",
                        "target_resource": str(recipient),
                        "title": f"Revoke SSO Sessions for {recipient}",
                        "description": "Invalidate active OAuth refresh tokens and require MFA step-up.",
                        "recommendation_reason": "Prevent unauthorized session reuse following targeted spear-phish.",
                        "risk_impact": "medium",
                    }
                )
        elif trigger == "intrusion":
            target = payload.get("user_identifier") or (ips[0] if ips else "targeted_account")
            actions.append(
                {
                    "action_type": "restrict_account_and_ip",
                    "target_resource": str(target),
                    "title": f"Enforce Conditional Access & Block Anomalous Source ({target})",
                    "description": "Temporarily enforce step-up MFA and rate-limit offending ASN/IP.",
                    "recommendation_reason": risk.get("summary", "Isolation Forest detected anomalous authentication pattern."),
                    "risk_impact": severity,
                }
            )
        elif trigger == "malware":
            target = payload.get("filename") or (det.get("extracted_hashes") or ["artifact"])[0]
            actions.append(
                {
                    "action_type": "quarantine_artifact",
                    "target_resource": str(target),
                    "title": f"Quarantine Suspicious File & Block SHA-256 ({target})",
                    "description": "Move artifact to non-executable quarantine vault and distribute hash block rule.",
                    "recommendation_reason": risk.get("summary", "Static metadata classifier flagged suspicious file."),
                    "risk_impact": severity,
                }
            )
        else:
            actions.append(
                {
                    "action_type": "analyst_containment_review",
                    "target_resource": state.get("incident_code") or "SOC-QUEUE",
                    "title": "Review Containment Posture & Notify Asset Owner",
                    "description": "Verify asset telemetry and confirm containment boundaries.",
                    "recommendation_reason": risk.get("summary", "Automated investigation completed."),
                    "risk_impact": severity,
                }
            )

        out = ResponseOutput(
            recommended_actions=actions,
            requires_human_approval=True,
            summary=f"Prepared {len(actions)} containment recommendation(s); queued for mandatory human approval.",
        )
        return out.model_dump()

    res, trace, errs, retries = _execute_with_retry(
        "response_agent",
        "Response Agent",
        "Prepare defensive containment plan and queue actions for human approval",
        _run,
    )
    finding = {
        "agent_name": "response_agent",
        "finding_type": "response_plan",
        "severity": risk.get("severity", "medium"),
        "confidence": 0.90,
        "title": f"Prepared {len(res.get('recommended_actions', []))} Human-Gated Containment Action(s)",
        "summary": res.get("summary", ""),
        "evidence_json": res,
    }
    return {
        "response_output": res,
        "agent_traces": [trace],
        "findings_buffer": [finding] if res else [],
        "errors": errs,
        "retry_counts": {"response_agent": retries},
    }


def central_orchestrator_finalize(state: CyberSentinelState) -> dict[str, Any]:
    risk = state.get("risk_output") or {}
    resp = state.get("response_output") or {}
    traces = state.get("agent_traces") or []

    summary = {
        "workflow_run_id": state.get("workflow_run_id"),
        "severity": risk.get("severity", "medium"),
        "risk_score": risk.get("risk_score", 50.0),
        "confidence": risk.get("confidence", 0.75),
        "agents_executed": len(traces) + 1,
        "recommended_actions_count": len(resp.get("recommended_actions", [])),
        "errors": state.get("errors", []),
    }
    trace = {
        "agent_name": "central_orchestrator",
        "agent_role": "Central Orchestrator",
        "status": "completed",
        "assigned_task": "Consolidate multi-agent findings and finalize investigation output",
        "duration_ms": 22,
        "summary": f"Consolidated {len(traces)} agent outputs; final severity={summary['severity'].upper()} ({summary['risk_score']}/100).",
        "output": summary,
    }
    return {"final_summary": summary, "agent_traces": [trace]}
