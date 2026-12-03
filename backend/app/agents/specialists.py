import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable
from sqlalchemy.orm import Session
from app.agents.schemas import (
    CyberSentinelState,
    DetectionOutput,
    InvestigationOutput,
    InvestigationPlan,
    PhishingOutput,
    ResponseOutput,
    RiskAssessmentOutput,
    ThreatIntelOutput,
    VerificationOutput,
)
from app.agents.tools import (
    calibrate_confidence,
    tool_analyze_phishing_artifacts,
    tool_calculate_explainable_risk,
    tool_correlate_internal_telemetry,
    tool_correlate_threat_intel,
    tool_extract_observables,
    tool_map_mitre_attack,
)
from app.ml.services.ml_engine import ml_engine


def _new_evd_id() -> str:
    return f"EVD-{uuid.uuid4().hex[:8].upper()}"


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
            dur_ms = max(8, int((time.perf_counter() - start) * 1000))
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
            if attempt < max_retries:
                time.sleep(min(0.4, 0.05 * (2**attempt)))
    dur_ms = max(8, int((time.perf_counter() - start) * 1000))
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
    """Autonomous Investigation Planner: inspects available telemetry and selects required specialist agents."""
    trigger = state.get("trigger_type", "general")
    payload = state.get("payload") or {}
    obs = tool_extract_observables(payload)

    has_email = trigger == "phishing" or any(k in payload for k in ("email_body", "subject", "sender", "reply_to"))
    has_observables = bool(obs["ips"] or obs["domains"] or obs["urls"] or obs["hashes"])

    targets: list[str] = []
    if has_email:
        targets.append("phishing_agent")
    if has_observables or trigger in {"intrusion", "malware", "threat_intel", "general"}:
        targets.append("threat_intel_agent")
    if not targets:
        targets.append("threat_intel_agent")

    selected_agents = ["central_orchestrator", "detection_agent"] + targets + [
        "investigation_agent",
        "self_verification",
        "risk_assessment_agent",
        "response_agent",
    ]
    planned_steps = [
        {"step": 1, "agent": "detection_agent", "task": "Classify event & extract observables (IP/domain/URL/hash)", "depends_on": []},
    ]
    step_num = 2
    if "phishing_agent" in targets:
        planned_steps.append(
            {"step": step_num, "agent": "phishing_agent", "task": "Inspect headers, URL lexical features, attachments & Phishing ML", "depends_on": ["detection_agent"]}
        )
        step_num += 1
    if "threat_intel_agent" in targets:
        planned_steps.append(
            {"step": step_num, "agent": "threat_intel_agent", "task": "Enrich observables across configured TI sources", "depends_on": ["detection_agent"]}
        )
        step_num += 1
    planned_steps.extend(
        [
            {"step": step_num, "agent": "investigation_agent", "task": "Correlate historical events, memory & MITRE ATT&CK", "depends_on": targets},
            {"step": step_num + 1, "agent": "self_verification", "task": "Verify evidence completeness, conflicts & uncertainty", "depends_on": ["investigation_agent"]},
            {"step": step_num + 2, "agent": "risk_assessment_agent", "task": "Calculate explainable risk score & confidence category", "depends_on": ["self_verification"]},
            {"step": step_num + 3, "agent": "response_agent", "task": "Generate human-gated defensive plan if risk warrants", "depends_on": ["risk_assessment_agent"]},
        ]
    )

    priority = "high" if (has_email or payload.get("failed_login_freq", 0) >= 5 or trigger in {"malware", "intrusion"}) else "medium"
    rationale = (
        f"Trigger '{trigger}' with email_context={has_email}, observables={sum(len(v) for v in obs.values())}. "
        f"Selected branches: {', '.join(targets)}."
    )
    plan = InvestigationPlan(
        plan_id=f"PLAN-{uuid.uuid4().hex[:6].upper()}",
        priority=priority,
        selected_agents=selected_agents,
        planned_steps=planned_steps,
        rationale=rationale,
    ).model_dump()

    trace = {
        "agent_name": "central_orchestrator",
        "agent_role": "Central Orchestrator",
        "status": "completed",
        "assigned_task": f"Plan & delegate {trigger} investigation",
        "duration_ms": 14,
        "summary": rationale,
        "output": plan,
    }
    return {
        "investigation_plan": plan,
        "route_targets": targets,
        "followup_done": False,
        "agent_traces": [trace],
    }


def detection_agent_node(state: CyberSentinelState) -> dict[str, Any]:
    payload = state.get("payload") or {}
    trigger = state.get("trigger_type", "general")

    def _run() -> dict[str, Any]:
        obs = tool_extract_observables(payload)
        patterns: list[str] = []
        if trigger == "phishing":
            patterns.append("Inbound email inspection triggered")
        elif trigger == "intrusion":
            patterns.append("Authentication telemetry anomaly check")
        elif trigger == "malware":
            patterns.append("Static binary metadata triage (non-executing)")
        else:
            patterns.append("General security event triage")

        if obs["ips"]:
            patterns.append(f"Extracted {len(obs['ips'])} IP indicator(s)")
        if obs["domains"]:
            patterns.append(f"Extracted {len(obs['domains'])} domain(s)")
        if obs["urls"]:
            patterns.append(f"Extracted {len(obs['urls'])} URL(s)")
        if obs["hashes"]:
            patterns.append(f"Extracted {len(obs['hashes'])} SHA-256 hash(es)")

        has_obs = any(obs.values()) or bool(payload.get("failed_login_freq"))
        priority = "high" if (trigger == "phishing" or payload.get("failed_login_freq", 0) >= 5 or obs["hashes"]) else "medium"
        conf_cat = calibrate_confidence(0.86 if has_obs else 0.45, has_evidence=has_obs)

        out = DetectionOutput(
            category=trigger,
            priority=priority,
            extracted_ips=obs["ips"],
            extracted_domains=obs["domains"],
            extracted_urls=obs["urls"],
            extracted_hashes=obs["hashes"],
            suspicious_patterns=patterns,
            confidence_category=conf_cat,
            summary=(
                f"Classified as {trigger} ({priority} priority); extracted {len(obs['ips'])} IPs, "
                f"{len(obs['domains'])} domains, {len(obs['urls'])} URLs, {len(obs['hashes'])} hashes."
            ),
        )
        return out.model_dump()

    res, trace, errs, retries = _execute_with_retry(
        "detection_agent",
        "Detection Agent",
        "Classify incoming security event and extract observables",
        _run,
    )
    evd_id = _new_evd_id()
    finding = {
        "evidence_id": evd_id,
        "agent_name": "detection_agent",
        "finding_type": "event_classification",
        "severity": res.get("priority", "medium"),
        "confidence": 0.86,
        "confidence_category": res.get("confidence_category", "medium"),
        "verification_status": "verified",
        "source_attribution": "Detection Agent (Regex + Telemetry Parser)",
        "title": f"Event Classified: {res.get('category', trigger).upper()}",
        "summary": res.get("summary", ""),
        "evidence_json": res,
    }
    return {
        "detection_output": res,
        "agent_traces": [trace],
        "findings_buffer": [finding] if res else [],
        "evidence_items": [{"evidence_id": evd_id, "source": "detection_agent", "observation": res.get("summary", ""), "timestamp": datetime.now(timezone.utc).isoformat()}],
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
        artifacts = tool_analyze_phishing_artifacts(payload, ml_pred.get("extracted_urls", []))

        social_markers = [f"Keyword trigger: '{kw}'" for kw in ml_pred.get("keyword_hits", [])[:6]]
        if ml_pred.get("domain_mismatch"):
            social_markers.append("Sender domain mismatches Reply-To domain")
        if any(not u["uses_https"] for u in artifacts["url_characteristics"]):
            social_markers.append("Credential/action link lacks HTTPS encryption")
        if any(u["suspicious_typosquat"] for u in artifacts["url_characteristics"]):
            social_markers.append("Potential brand lookalike / typosquat domain pattern")
        if any(a["double_extension"] or a["risky_extension"] for a in artifacts["attachment_metadata"]):
            social_markers.append("Suspicious attachment metadata (double/executable extension)")

        sender_dom = sender.split("@")[-1].lower() if "@" in sender else ""
        reply_dom = reply_to.split("@")[-1].lower() if "@" in reply_to else sender_dom
        prob = float(ml_pred.get("probability", 0.5))
        conf_cat = calibrate_confidence(prob, has_evidence=bool(subject or body or urls))

        out = PhishingOutput(
            sender_domain=sender_dom,
            reply_domain=reply_dom,
            domain_mismatch=bool(ml_pred.get("domain_mismatch")),
            extracted_urls=ml_pred.get("extracted_urls", []),
            url_characteristics=artifacts["url_characteristics"],
            attachment_metadata=artifacts["attachment_metadata"],
            social_engineering_indicators=social_markers,
            ml_prediction=ml_pred,
            confidence_category=conf_cat,
            summary=(
                f"Phishing ML ({ml_pred.get('prediction_source')}): {ml_pred.get('prediction', 'unknown').upper()} "
                f"at {round(prob * 100, 1)}% probability; {len(social_markers)} social-engineering indicator(s)."
            ),
        )
        return out.model_dump()

    res, trace, errs, retries = _execute_with_retry(
        "phishing_agent",
        "Phishing Analysis Agent",
        "Inspect email headers, URL lexical features, safe attachment metadata & ML score",
        _run,
    )
    prob = float(res.get("ml_prediction", {}).get("probability", 0.5))
    evd_id = _new_evd_id()
    finding = {
        "evidence_id": evd_id,
        "agent_name": "phishing_agent",
        "finding_type": "phishing_analysis",
        "severity": "critical" if prob >= 0.8 else ("high" if prob >= 0.5 else "low"),
        "confidence": prob,
        "confidence_category": res.get("confidence_category", "medium"),
        "verification_status": "verified",
        "source_attribution": f"Phishing Agent ({res.get('ml_prediction', {}).get('model_name', 'phishing_rf')})",
        "title": "Phishing Header, URL & Attachment Metadata Analysis",
        "summary": res.get("summary", ""),
        "evidence_json": res,
    }
    return {
        "phishing_output": res,
        "agent_traces": [trace],
        "findings_buffer": [finding] if res else [],
        "evidence_items": [{"evidence_id": evd_id, "source": "phishing_agent", "observation": res.get("summary", ""), "timestamp": datetime.now(timezone.utc).isoformat()}],
        "errors": errs,
        "retry_counts": {"phishing_agent": retries},
    }


def make_threat_intel_node(db: Session):
    def threat_intel_agent_node(state: CyberSentinelState) -> dict[str, Any]:
        det = state.get("detection_output") or {}
        payload = state.get("payload") or {}
        is_followup = bool(state.get("verification_output", {}).get("needs_followup"))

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

            if not candidates:
                out = ThreatIntelOutput(
                    confidence_category="insufficient_evidence",
                    intelligence_sources=["none"],
                    summary="Insufficient evidence: no IP, domain, URL, or file hash observables present to enrich.",
                )
                return out.model_dump()

            query_ext = bool(payload.get("query_external", False))
            ti_res = tool_correlate_threat_intel(db, candidates, query_external=query_ext)
            matched = ti_res["matched_indicators"]
            ext_hits = ti_res["external_findings"]
            matched_vals = {m["indicator"] for m in matched} | {e["indicator"] for e in ext_hits}

            new_iocs: list[dict[str, Any]] = []
            for ioc_type, val in candidates:
                if val not in matched_vals:
                    suspicious = (
                        (any(ch.isdigit() for ch in val) and ioc_type == "domain")
                        or val.startswith("http://")
                        or ioc_type == "sha256"
                        or payload.get("failed_login_freq", 0) >= 8
                    )
                    new_iocs.append(
                        {
                            "indicator": val,
                            "type": ioc_type,
                            "classification": "Suspicious Observable" if suspicious else "Observed Artifact",
                            "severity": "high" if suspicious else "medium",
                            "confidence": 0.72 if suspicious else 0.48,
                            "source_type": "internal_telemetry",
                            "source_name": "Threat Intelligence Agent",
                        }
                    )

            sources = list(ti_res["sources"]) or ["internal_telemetry"]
            has_hits = bool(matched or ext_hits)
            conf_cat = calibrate_confidence(0.88 if ext_hits else (0.76 if matched else 0.45), has_evidence=has_hits)

            out = ThreatIntelOutput(
                matched_indicators=matched,
                new_indicators=new_iocs,
                external_findings=ext_hits,
                unavailable_providers=ti_res["unavailable_providers"],
                intelligence_sources=sources,
                confidence_category=conf_cat,
                summary=(
                    f"{'[Follow-up] ' if is_followup else ''}Correlated {len(candidates)} IOC(s): "
                    f"{len(matched)} local TI match(es), {len(ext_hits)} external hit(s), {len(new_iocs)} newly observed."
                ),
            )
            return out.model_dump()

        res, trace, errs, retries = _execute_with_retry(
            "threat_intel_agent",
            "Threat Intelligence Agent",
            "Correlate IPs, domains, URLs, and hashes against internal & configured external TI sources",
            _run,
        )
        matched_cnt = len(res.get("matched_indicators", [])) + len(res.get("external_findings", []))
        evd_id = _new_evd_id()
        finding = {
            "evidence_id": evd_id,
            "agent_name": "threat_intel_agent",
            "finding_type": "threat_intel_enrichment",
            "severity": "high" if matched_cnt > 0 else "low",
            "confidence": 0.88 if matched_cnt > 0 else 0.50,
            "confidence_category": res.get("confidence_category", "medium"),
            "verification_status": "verified" if matched_cnt > 0 else "partial",
            "source_attribution": ", ".join(res.get("intelligence_sources", ["internal_telemetry"])),
            "title": f"IOC Enrichment ({matched_cnt} known match(es))",
            "summary": res.get("summary", ""),
            "evidence_json": res,
        }
        return {
            "threat_intel_output": res,
            "followup_done": True if is_followup else state.get("followup_done", False),
            "agent_traces": [trace],
            "findings_buffer": [finding] if res else [],
            "evidence_items": [{"evidence_id": evd_id, "source": "threat_intel_agent", "observation": res.get("summary", ""), "timestamp": datetime.now(timezone.utc).isoformat()}],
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
        ml_res = state.get("ml_result") or (phish.get("ml_prediction") if phish else {}) or {}

        def _run() -> dict[str, Any]:
            corr = tool_correlate_internal_telemetry(
                db,
                ips=det.get("extracted_ips", []),
                domains=det.get("extracted_domains", []),
                hashes=det.get("extracted_hashes", []),
                user_identifier=str(payload.get("recipient") or payload.get("user_identifier") or ""),
                actor_user_id=state.get("actor_user_id"),
            )
            mitre = tool_map_mitre_attack(
                state.get("trigger_type", "general"),
                phish_out=phish,
                det_out=det,
                ml_result=ml_res,
            )

            timeline = [{"stage": "Initial Detection", "detail": det.get("summary", "Event ingested")}]
            if phish:
                timeline.append({"stage": "Phishing Inspection", "detail": phish.get("summary", "")})
            if ti:
                timeline.append({"stage": "Threat Intel Enrichment", "detail": ti.get("summary", "")})
            if corr["memory_hits"]:
                timeline.append({"stage": "Memory Recall", "detail": f"Matched {len(corr['memory_hits'])} prior investigation memory entry(ies)."})

            attack_seq = [
                {"step": 1, "stage": "Ingress / Trigger", "detail": f"Vector: {state.get('trigger_type', 'general')}"},
                {
                    "step": 2,
                    "stage": "Observables",
                    "detail": ", ".join(det.get("extracted_ips", []) + det.get("extracted_domains", [])) or "No network observables",
                },
                {
                    "step": 3,
                    "stage": "Target Context",
                    "detail": f"Target: {payload.get('recipient') or payload.get('user_identifier') or payload.get('hostname') or 'Corporate Asset'}",
                },
            ]
            if mitre:
                attack_seq.append(
                    {"step": 4, "stage": "MITRE ATT&CK", "detail": ", ".join(f"{m['technique_id']} ({m['name']})" for m in mitre)}
                )

            conf_cat = calibrate_confidence(0.84 if (corr["correlated_events"] or mitre) else 0.55, has_evidence=bool(det))
            out = InvestigationOutput(
                correlated_events=corr["correlated_events"],
                memory_hits=corr["memory_hits"],
                mitre_techniques=mitre,
                timeline=timeline,
                attack_sequence=attack_seq,
                confidence_category=conf_cat,
                summary=f"Built {len(timeline)}-stage timeline, correlated {len(corr['correlated_events'])} event(s), mapped {len(mitre)} ATT&CK technique(s).",
            )
            return out.model_dump()

        res, trace, errs, retries = _execute_with_retry(
            "investigation_agent",
            "Investigation Agent",
            "Correlate historical events, scoped memory, and MITRE ATT&CK techniques",
            _run,
        )
        evd_id = _new_evd_id()
        finding = {
            "evidence_id": evd_id,
            "agent_name": "investigation_agent",
            "finding_type": "investigation_correlation",
            "severity": "medium",
            "confidence": 0.84,
            "confidence_category": res.get("confidence_category", "medium"),
            "verification_status": "verified",
            "source_attribution": "Investigation Agent (Event Correlator + MITRE KB)",
            "title": "Evidence Timeline & Attack Sequence Reconstructed",
            "summary": res.get("summary", ""),
            "evidence_json": res,
        }
        return {
            "investigation_output": res,
            "mitre_techniques": res.get("mitre_techniques", []),
            "agent_traces": [trace],
            "findings_buffer": [finding] if res else [],
            "evidence_items": [{"evidence_id": evd_id, "source": "investigation_agent", "observation": res.get("summary", ""), "timestamp": datetime.now(timezone.utc).isoformat()}],
            "errors": errs,
            "retry_counts": {"investigation_agent": retries},
        }

    return investigation_agent_node


def self_verification_node(state: CyberSentinelState) -> dict[str, Any]:
    """Verify retrieved evidence, detect conflicts, and request one TI follow-up if needed."""
    det = state.get("detection_output") or {}
    phish = state.get("phishing_output") or {}
    ti = state.get("threat_intel_output") or {}
    inv = state.get("investigation_output") or {}
    ml_res = state.get("ml_result") or (phish.get("ml_prediction") if phish else {}) or {}

    sources_verified = list(ti.get("intelligence_sources", []))
    if ml_res:
        sources_verified.append(ml_res.get("prediction_source", "ml_model"))

    conflicts: list[str] = []
    missing: list[str] = []

    ml_pred_label = str(ml_res.get("prediction", "")).lower()
    ti_matched = ti.get("matched_indicators", []) + ti.get("external_findings", [])
    if ml_pred_label in {"legitimate", "benign", "normal"} and ti_matched:
        conflicts.append("ML classifier rated sample benign/normal, but Threat Intelligence matched known suspicious IOC(s).")
    if not det.get("extracted_ips") and not det.get("extracted_domains") and not det.get("extracted_hashes") and not ml_res:
        missing.append("No network observables, file hashes, or ML features were supplied.")
    if ti.get("unavailable_providers"):
        missing.append(f"External providers unavailable/unconfigured: {', '.join(ti['unavailable_providers'][:4])}")

    # Trigger one follow-up if observables exist but TI node did not run yet
    has_obs = bool(det.get("extracted_ips") or det.get("extracted_domains") or det.get("extracted_hashes"))
    needs_followup = bool(has_obs and not ti and not state.get("followup_done", False))

    conf_cat = calibrate_confidence(
        0.82 if (ti_matched or ml_res) else 0.45,
        has_evidence=bool(ti_matched or ml_res or inv.get("correlated_events")),
        conflict=bool(conflicts),
    )

    ver = VerificationOutput(
        data_retrieved=bool(det or ti or inv),
        sources_verified=list(dict.fromkeys(sources_verified)),
        conflicts_detected=conflicts,
        missing_evidence=missing,
        needs_followup=needs_followup,
        confidence_category=conf_cat,
        summary=(
            f"Self-verification: confidence={conf_cat}, conflicts={len(conflicts)}, "
            f"missing_items={len(missing)}, followup={needs_followup}."
        ),
    ).model_dump()

    trace = {
        "agent_name": "central_orchestrator",
        "agent_role": "Central Orchestrator (Self-Verification)",
        "status": "completed",
        "assigned_task": "Verify evidence completeness, conflicts, and confidence calibration",
        "duration_ms": 10,
        "summary": ver["summary"],
        "output": ver,
    }
    return {"verification_output": ver, "agent_traces": [trace]}


def make_risk_assessment_node(db: Session):
    def risk_assessment_agent_node(state: CyberSentinelState) -> dict[str, Any]:
        phish = state.get("phishing_output") or {}
        ti = state.get("threat_intel_output") or {}
        inv = state.get("investigation_output") or {}
        ver = state.get("verification_output") or {}
        ml_res = state.get("ml_result") or {}
        asset_id = state.get("asset_id")
        trigger = state.get("trigger_type", "general")

        def _run() -> dict[str, Any]:
            calc = tool_calculate_explainable_risk(
                db,
                trigger_type=trigger,
                phish_out=phish,
                ti_out=ti,
                inv_out=inv,
                ml_result=ml_res,
                asset_id=asset_id,
                verification=ver,
            )
            out = RiskAssessmentOutput(
                risk_score=calc["risk_score"],
                severity=calc["severity"],
                confidence=calc["confidence"],
                confidence_category=calc["confidence_category"],
                scoring_factors=calc["scoring_factors"],
                risk_breakdown=calc["risk_breakdown"],
                uncertainty_notes=calc["uncertainty_notes"],
                summary=(
                    f"Assessed risk {calc['risk_score']}/100 ({calc['severity'].upper()}) | "
                    f"confidence={calc['confidence_category'].upper()} ({round(calc['confidence'] * 100, 1)}%)."
                ),
            )
            return out.model_dump()

        res, trace, errs, retries = _execute_with_retry(
            "risk_assessment_agent",
            "Risk Assessment Agent",
            "Evaluate composite explainable risk, impact, and confidence calibration",
            _run,
        )
        evd_id = _new_evd_id()
        finding = {
            "evidence_id": evd_id,
            "agent_name": "risk_assessment_agent",
            "finding_type": "risk_assessment",
            "severity": res.get("severity", "medium"),
            "confidence": float(res.get("confidence", 0.6)),
            "confidence_category": res.get("confidence_category", "medium"),
            "verification_status": "conflicting" if (ver.get("conflicts_detected")) else "verified",
            "source_attribution": "Risk Assessment Agent (Explainable Composite Scorer)",
            "title": f"Risk Rating: {res.get('risk_score', 50)}/100 ({res.get('severity', 'medium').upper()})",
            "summary": res.get("summary", ""),
            "evidence_json": res,
        }
        return {
            "risk_output": res,
            "agent_traces": [trace],
            "findings_buffer": [finding] if res else [],
            "evidence_items": [{"evidence_id": evd_id, "source": "risk_assessment_agent", "observation": res.get("summary", ""), "timestamp": datetime.now(timezone.utc).isoformat()}],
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
                    "target_resource": state.get("incident_code") or (ips[0] if ips else "SOC-QUEUE"),
                    "title": "Review Containment Posture & Monitor Observables",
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
    evd_id = _new_evd_id()
    finding = {
        "evidence_id": evd_id,
        "agent_name": "response_agent",
        "finding_type": "response_plan",
        "severity": risk.get("severity", "medium"),
        "confidence": 0.90,
        "confidence_category": "high",
        "verification_status": "verified",
        "source_attribution": "Response Agent (Human-Gated Playbook Generator)",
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
    ver = state.get("verification_output") or {}
    traces = state.get("agent_traces") or []

    summary = {
        "workflow_run_id": state.get("workflow_run_id"),
        "plan_id": (state.get("investigation_plan") or {}).get("plan_id"),
        "severity": risk.get("severity", "medium"),
        "risk_score": risk.get("risk_score", 50.0),
        "confidence": risk.get("confidence", 0.65),
        "confidence_category": risk.get("confidence_category", ver.get("confidence_category", "medium")),
        "agents_executed": len(traces) + 1,
        "recommended_actions_count": len(resp.get("recommended_actions", [])),
        "evidence_count": len(state.get("evidence_items", [])),
        "errors": state.get("errors", []),
    }
    trace = {
        "agent_name": "central_orchestrator",
        "agent_role": "Central Orchestrator",
        "status": "completed",
        "assigned_task": "Consolidate verified findings and finalize investigation output",
        "duration_ms": 16,
        "summary": (
            f"Consolidated {len(traces)} steps; severity={summary['severity'].upper()} ({summary['risk_score']}/100), "
            f"confidence={summary['confidence_category'].upper()}."
        ),
        "output": summary,
    }
    return {"final_summary": summary, "agent_traces": [trace]}
