import re
import time
import uuid
from typing import Any, Optional, TypedDict
from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.chatbot import tools as cb_tools
from app.chatbot.knowledge_base import detect_prompt_injection, lookup_cyber_kb
from app.chatbot.llm_provider import llm_client
from app.models import (
    AgentExecution,
    ChatAgentCall,
    ChatContext,
    ChatMessage,
    ChatSession,
    Incident,
    User,
)

INCIDENT_CODE_RE = re.compile(r"\bINC-\d{3,5}\b", re.IGNORECASE)
ASSET_CODE_RE = re.compile(r"\bAST-[A-Z]+-\d{2,4}\b", re.IGNORECASE)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|ru|xyz|io|info|biz|top|co|uk|de|local)\b",
    re.IGNORECASE,
)

AGENT_NAME_ALIASES = {
    "detection": "detection_agent",
    "phishing": "phishing_agent",
    "threat intelligence": "threat_intel_agent",
    "threat intel": "threat_intel_agent",
    "investigation": "investigation_agent",
    "risk": "risk_assessment_agent",
    "response": "response_agent",
    "orchestrator": "central_orchestrator",
}


class ChatbotStructuredResponse(BaseModel):
    intent: str
    confidence_category: str = "medium"
    tools_executed: list[str] = Field(default_factory=list)
    source_distinction: dict[str, str] = Field(default_factory=dict)
    missing_evidence: list[str] = Field(default_factory=list)
    incident_summary: Optional[str] = None
    threat_classification: Optional[str] = None
    supporting_evidence: list[str] = Field(default_factory=list)
    ml_prediction: Optional[str] = None
    agent_findings: list[str] = Field(default_factory=list)
    risk_assessment: Optional[str] = None
    defensive_recommendations: list[str] = Field(default_factory=list)
    required_approvals: list[str] = Field(default_factory=list)
    report_url: Optional[str] = None


class ChatbotState(TypedDict, total=False):
    content: str
    user_role: str
    user_id: int
    session_incident_code: Optional[str]
    incident_code_override: Optional[str]
    force_delegate: bool
    conversation_history: list[dict[str, str]]

    intent: str
    entities: dict[str, Any]
    selected_tools: list[str]
    tool_outputs: dict[str, Any]
    delegated_agents: list[dict[str, Any]]
    evidence_refs: list[dict[str, Any]]
    confidence_category: str
    missing_evidence: list[str]
    db_error: Optional[str]
    rbac_blocked: Optional[str]
    reply_text: str
    structured_payload: dict[str, Any]
    model_mode: str
    is_fallback: bool


def _extract_entities(message: str) -> dict[str, Any]:
    inc_m = INCIDENT_CODE_RE.search(message)
    ast_m = ASSET_CODE_RE.search(message)
    url_m = URL_RE.findall(message)
    ip_m = IP_RE.findall(message)
    hash_m = SHA256_RE.findall(message)
    dom_m = [d.lower() for d in DOMAIN_RE.findall(message) if not any(d.lower() in u.lower() for u in url_m)]

    matched_agent = None
    lower = message.lower()
    for alias, canonical in AGENT_NAME_ALIASES.items():
        if alias in lower and "agent" in lower:
            matched_agent = canonical
            break

    return {
        "incident_code": inc_m.group(0).upper() if inc_m else None,
        "asset_code": ast_m.group(0).upper() if ast_m else None,
        "urls": list(dict.fromkeys(url_m)),
        "ips": list(dict.fromkeys(ip_m)),
        "hashes": list(dict.fromkeys(hash_m)),
        "domains": list(dict.fromkeys(dom_m)),
        "agent_name": matched_agent,
    }


def _node_validate_and_classify(state: ChatbotState) -> dict[str, Any]:
    raw = (state.get("content") or "").strip()
    if not raw:
        return {
            "intent": "empty_invalid",
            "entities": {},
            "confidence_category": "insufficient_evidence",
            "missing_evidence": ["Empty input received."],
        }

    inj = detect_prompt_injection(raw)
    if inj:
        return {
            "intent": "prompt_injection_blocked",
            "entities": {},
            "confidence_category": "high",
            "tool_outputs": {"security_notice": inj},
        }

    lower = raw.lower()
    entities = _extract_entities(raw)
    if state.get("incident_code_override"):
        entities["incident_code"] = state["incident_code_override"].upper()

    has_ioc = bool(entities["ips"] or entities["domains"] or entities["urls"] or entities["hashes"])
    kb_hit = lookup_cyber_kb(raw)

    # Order matters: check explicit greetings, reports, investigations, dashboard/KPI, alerts, assets, agents, TI, incident QA, KB
    if re.fullmatch(r"(hi|hello|hey|greetings|good\s+(morning|afternoon|evening)|help|\?)[!.]*", lower):
        intent = "greeting_help"
    elif any(k in lower for k in ["generate report", "generate a report", "incident report", "export pdf", "download pdf"]):
        intent = "reporting"
    elif any(k in lower for k in ["from:", "subject:", "reply-to:", "phishing email"]) and ("@" in raw or "http" in lower or len(raw) > 80):
        intent = "phishing_analysis"
    elif state.get("force_delegate") or any(k in lower for k in ["investigate", "run agents", "delegate", "re-analyze", "reanalyze", "analyse", "analyze", "check whether"]):
        intent = "investigate"
    elif any(k in lower for k in ["how many active incident", "dashboard", "kpi", "stats", "unresolved incident", "active incidents"]):
        intent = "dashboard_qa"
    elif any(k in lower for k in ["critical alert", "today's", "show alert", "recent alert", "network event"]):
        intent = "alert_qa"
    elif entities["asset_code"] or any(k in lower for k in ["highest risk", "which assets", "asset risk", "assets have"]):
        intent = "asset_qa"
    elif entities["agent_name"] or any(k in lower for k in ["agent execution", "latest agent", "agent status", "agent discover", "agent finding"]):
        intent = "agent_status_qa"
    elif entities["incident_code"] or any(k in lower for k in ["this incident", "latest security incident", "classified as critical", "why was", "what should i do next", "next step", "approval", "pending"]):
        intent = "incident_qa"
    elif has_ioc or any(k in lower for k in ["suspicious ip", "threat intel", "ioc", "indicator", "which ip"]):
        intent = "threat_intel_qa"
    elif kb_hit is not None:
        intent = "general_cyber_qa"
    else:
        intent = "unknown_out_of_scope"

    return {"intent": intent, "entities": entities}


def _node_plan_tools(state: ChatbotState) -> dict[str, Any]:
    intent = state.get("intent", "unknown_out_of_scope")
    entities = state.get("entities") or {}
    plan_map = {
        "greeting_help": [],
        "empty_invalid": [],
        "prompt_injection_blocked": [],
        "general_cyber_qa": ["lookup_cyber_kb"],
        "dashboard_qa": ["get_dashboard_stats", "get_active_incidents"],
        "alert_qa": ["search_alerts"],
        "asset_qa": ["get_asset_details"],
        "agent_status_qa": ["get_agent_status", "get_agent_findings"],
        "incident_qa": ["get_incident_details", "get_active_incidents"],
        "threat_intel_qa": ["analyse_ioc" if (entities.get("ips") or entities.get("domains") or entities.get("urls") or entities.get("hashes")) else "search_alerts"],
        "phishing_analysis": ["analyse_phishing_email"],
        "investigate": ["investigate_target"],
        "reporting": ["generate_incident_report"],
        "unknown_out_of_scope": [],
    }
    return {"selected_tools": plan_map.get(intent, [])}


def _make_execute_tools_node(db: Session):
    def _node_execute_tools(state: ChatbotState) -> dict[str, Any]:
        intent = state.get("intent")
        entities = state.get("entities") or {}
        content = state.get("content") or ""
        role = state.get("user_role", "viewer")
        session_inc = state.get("session_incident_code")
        outputs: dict[str, Any] = dict(state.get("tool_outputs") or {})
        ev_refs: list[dict[str, Any]] = []
        delegated: list[dict[str, Any]] = []
        rbac_blocked = None

        try:
            if intent == "general_cyber_qa":
                kb = lookup_cyber_kb(content)
                if kb:
                    outputs["kb_entry"] = kb
                return {"tool_outputs": outputs, "evidence_refs": ev_refs}

            if intent == "dashboard_qa":
                outputs["dashboard_stats"] = cb_tools.get_dashboard_stats(db)
                outputs["active_incidents"] = cb_tools.get_active_incidents(db)
                for inc in outputs["active_incidents"][:4]:
                    ev_refs.append({"type": "incident", "id": inc["incident_code"]})
                return {"tool_outputs": outputs, "evidence_refs": ev_refs}

            if intent == "alert_qa":
                sev = "critical" if "critical" in content.lower() else None
                today = "today" in content.lower()
                alerts = cb_tools.search_alerts(db, severity=sev, today_only=today, limit=10)
                if not alerts and today:
                    alerts = cb_tools.search_alerts(db, severity=sev, today_only=False, limit=10)
                    outputs["note"] = "No alerts within last 24h; showing most recent persisted alerts."
                outputs["alerts"] = alerts
                for a in alerts[:5]:
                    ev_refs.append({"type": "event", "id": a["event_code"]})
                return {"tool_outputs": outputs, "evidence_refs": ev_refs}

            if intent == "asset_qa":
                assets = cb_tools.get_asset_details(db, query=entities.get("asset_code"))
                outputs["assets"] = assets
                for a in assets[:4]:
                    ev_refs.append({"type": "asset", "id": a["asset_code"]})
                return {"tool_outputs": outputs, "evidence_refs": ev_refs}

            if intent == "agent_status_qa":
                outputs["agent_status"] = cb_tools.get_agent_status(db)
                outputs["agent_findings"] = cb_tools.get_agent_findings(
                    db,
                    agent_name=entities.get("agent_name"),
                    incident_code=entities.get("incident_code"),
                )
                for f in outputs["agent_findings"][:4]:
                    if f.get("evidence_id"):
                        ev_refs.append({"type": "evidence", "id": f["evidence_id"]})
                return {"tool_outputs": outputs, "evidence_refs": ev_refs}

            if intent == "reporting":
                target_code = entities.get("incident_code") or session_inc
                if not target_code:
                    latest = db.query(Incident).order_by(Incident.created_at.desc()).first()
                    target_code = latest.incident_code if latest else None
                if target_code:
                    outputs["report"] = cb_tools.generate_incident_report(db, target_code)
                    outputs["incident_details"] = cb_tools.get_incident_details(db, target_code)
                    ev_refs.append({"type": "incident", "id": target_code})
                else:
                    outputs["report"] = {"generated": False, "error": "No incident specified or available."}
                return {"tool_outputs": outputs, "evidence_refs": ev_refs}

            if intent == "phishing_analysis":
                pred = cb_tools.analyse_phishing_email(db, subject=content[:120], body=content, urls=entities.get("urls"))
                outputs["phishing_ml"] = pred
                return {"tool_outputs": outputs, "evidence_refs": ev_refs}

            if intent == "threat_intel_qa":
                if entities["ips"]:
                    res = cb_tools.analyse_ip(db, entities["ips"][0])
                    outputs["ioc_analysis"] = res
                    ev_refs.append({"type": "ip", "id": entities["ips"][0]})
                elif entities["urls"]:
                    res = cb_tools.analyse_url(db, entities["urls"][0])
                    outputs["ioc_analysis"] = res
                    ev_refs.append({"type": "url", "id": entities["urls"][0]})
                elif entities["domains"]:
                    res = cb_tools.analyse_domain(db, entities["domains"][0])
                    outputs["ioc_analysis"] = res
                    ev_refs.append({"type": "domain", "id": entities["domains"][0]})
                elif entities["hashes"]:
                    res = cb_tools.analyse_file_hash(db, entities["hashes"][0])
                    outputs["ioc_analysis"] = res
                    ev_refs.append({"type": "sha256", "id": entities["hashes"][0]})
                else:
                    # Query suspicious IPs / indicators from DB
                    from app.models import ThreatIndicator

                    iocs = db.query(ThreatIndicator).order_by(ThreatIndicator.confidence.desc()).limit(6).all()
                    outputs["threat_indicators"] = [
                        {
                            "value": i.indicator_value,
                            "type": i.indicator_type,
                            "classification": i.classification,
                            "severity": i.severity,
                            "source_type": i.source_type,
                            "is_blocked": i.is_blocked,
                        }
                        for i in iocs
                    ]
                    for i in iocs:
                        ev_refs.append({"type": "indicator", "id": i.indicator_value})
                return {"tool_outputs": outputs, "evidence_refs": ev_refs}

            if intent == "incident_qa":
                target_code = entities.get("incident_code") or session_inc
                if not target_code and ("latest" in content.lower() or "this incident" in content.lower() or "next" in content.lower() or "approval" in content.lower() or "pending" in content.lower()):
                    latest = db.query(Incident).order_by(Incident.created_at.desc()).first()
                    target_code = latest.incident_code if latest else None

                if target_code:
                    det = cb_tools.get_incident_details(db, target_code)
                    outputs["incident_details"] = det
                    outputs["requested_incident_code"] = target_code
                    if det:
                        ev_refs.append({"type": "incident", "id": target_code})
                        for a in det.get("response_actions", []):
                            ev_refs.append({"type": "action", "id": a["action_code"]})
                else:
                    outputs["active_incidents"] = cb_tools.get_active_incidents(db)
                    outputs["pending_approvals"] = cb_tools.create_response_recommendation(
                        db, outputs["active_incidents"][0]["incident_code"]
                    ) if outputs["active_incidents"] else {}
                return {"tool_outputs": outputs, "evidence_refs": ev_refs}

            if intent == "investigate":
                has_standalone_ioc = bool(entities["ips"] or entities["urls"] or entities["domains"] or entities["hashes"])
                target_code = entities.get("incident_code") or (None if has_standalone_ioc else session_inc)

                # Always run read-only IOC/incident lookup first
                if entities["ips"]:
                    outputs["ioc_analysis"] = cb_tools.analyse_ip(db, entities["ips"][0])
                    ev_refs.append({"type": "ip", "id": entities["ips"][0]})
                elif entities["urls"]:
                    outputs["ioc_analysis"] = cb_tools.analyse_url(db, entities["urls"][0])
                    ev_refs.append({"type": "url", "id": entities["urls"][0]})
                elif entities["domains"]:
                    outputs["ioc_analysis"] = cb_tools.analyse_domain(db, entities["domains"][0])
                    ev_refs.append({"type": "domain", "id": entities["domains"][0]})
                elif entities["hashes"]:
                    outputs["ioc_analysis"] = cb_tools.analyse_file_hash(db, entities["hashes"][0])
                    ev_refs.append({"type": "sha256", "id": entities["hashes"][0]})

                if role not in {"admin", "analyst"}:
                    rbac_blocked = f"Authorization required: role '{role}' is read-only and cannot trigger multi-agent workflows."
                    if target_code:
                        outputs["incident_details"] = cb_tools.get_incident_details(db, target_code)
                    return {"tool_outputs": outputs, "evidence_refs": ev_refs, "rbac_blocked": rbac_blocked}

                user_obj = db.query(User).filter(User.id == state.get("user_id")).first()
                if target_code:
                    inc_det = cb_tools.get_incident_details(db, target_code)
                    if not inc_det:
                        outputs["incident_details"] = None
                        outputs["requested_incident_code"] = target_code
                        return {"tool_outputs": outputs, "evidence_refs": ev_refs}
                    inc_cat = inc_det["incident"]["category"]
                    wf_trigger = inc_cat if inc_cat in {"phishing", "intrusion", "malware"} else "general"
                    wf_res = cb_tools.start_investigation(
                        db,
                        trigger_type=wf_trigger,
                        payload={"title": inc_det["incident"]["title"], "description": inc_det["incident"]["description"]},
                        incident_code=target_code,
                        user=user_obj,
                    )
                    outputs["workflow_result"] = wf_res
                    outputs["incident_details"] = cb_tools.get_incident_details(db, target_code)
                    ev_refs.append({"type": "incident", "id": target_code})
                elif has_standalone_ioc:
                    wf_res = cb_tools.start_investigation(
                        db,
                        trigger_type="general",
                        payload={
                            "title": f"Chat IOC Investigation: {content[:80]}",
                            "source_ip": entities["ips"][0] if entities["ips"] else "",
                            "urls": entities["urls"],
                            "domain": entities["domains"][0] if entities["domains"] else "",
                            "sha256": entities["hashes"][0] if entities["hashes"] else "",
                        },
                        user=user_obj,
                    )
                    outputs["workflow_result"] = wf_res
                    if wf_res.get("incident"):
                        ev_refs.append({"type": "incident", "id": wf_res["incident"]["incident_code"]})
                else:
                    # Fallback to latest incident if user asked "Investigate" without specifying target
                    latest = db.query(Incident).order_by(Incident.created_at.desc()).first()
                    if latest:
                        wf_res = cb_tools.start_investigation(
                            db,
                            trigger_type=latest.category if latest.category in {"phishing", "intrusion", "malware"} else "general",
                            payload={"title": latest.title, "description": latest.description},
                            incident_code=latest.incident_code,
                            user=user_obj,
                        )
                        outputs["workflow_result"] = wf_res
                        outputs["incident_details"] = cb_tools.get_incident_details(db, latest.incident_code)
                        ev_refs.append({"type": "incident", "id": latest.incident_code})

                if outputs.get("workflow_result"):
                    wf = outputs["workflow_result"]
                    for tr in wf.get("agent_traces", []):
                        ex = (
                            db.query(AgentExecution)
                            .filter(
                                AgentExecution.workflow_run_id == wf["workflow_run_id"],
                                AgentExecution.agent_name == tr["agent_name"],
                            )
                            .first()
                        )
                        delegated.append(
                            {
                                "agent_name": tr["agent_name"],
                                "status": tr["status"],
                                "duration_ms": tr["duration_ms"],
                                "summary": tr["summary"],
                                "execution_id": ex.id if ex else None,
                            }
                        )
                return {"tool_outputs": outputs, "evidence_refs": ev_refs, "delegated_agents": delegated}

        except Exception as exc:
            return {"db_error": f"Database/tool retrieval unavailable: {exc}", "tool_outputs": outputs}

        return {"tool_outputs": outputs, "evidence_refs": ev_refs}

    return _node_execute_tools


def _node_verify_and_calibrate(state: ChatbotState) -> dict[str, Any]:
    intent = state.get("intent")
    outputs = state.get("tool_outputs") or {}
    missing: list[str] = []

    if state.get("db_error"):
        return {
            "confidence_category": "insufficient_evidence",
            "missing_evidence": [state["db_error"]],
        }

    if intent in {"empty_invalid", "unknown_out_of_scope"}:
        return {"confidence_category": "insufficient_evidence", "missing_evidence": ["No matching SOC entity or question topic."]}

    if intent == "incident_qa" and outputs.get("requested_incident_code") and not outputs.get("incident_details"):
        missing.append(f"Incident {outputs['requested_incident_code']} does not exist in the database.")
        return {"confidence_category": "insufficient_evidence", "missing_evidence": missing}

    if intent == "investigate" and outputs.get("requested_incident_code") and not outputs.get("incident_details"):
        missing.append(f"Incident {outputs['requested_incident_code']} was not found.")
        return {"confidence_category": "insufficient_evidence", "missing_evidence": missing}

    ioc = outputs.get("ioc_analysis")
    if ioc and ioc.get("confidence_category") == "insufficient_evidence":
        missing.append("No external or internal threat intelligence records matched this indicator.")
        return {"confidence_category": "insufficient_evidence", "missing_evidence": missing}

    if intent == "general_cyber_qa" and not outputs.get("kb_entry"):
        missing.append("Question topic is outside deterministic local KB and no LLM provider is configured.")
        return {"confidence_category": "low", "missing_evidence": missing}

    return {"confidence_category": "high", "missing_evidence": missing}


def _synthesize_deterministic(state: ChatbotState) -> str:
    intent = state.get("intent")
    outputs = state.get("tool_outputs") or {}
    conf_cat = state.get("confidence_category", "medium")
    missing = state.get("missing_evidence") or []

    if state.get("db_error"):
        return (
            "Database Retrieval Unavailable: CyberSentinel could not query SOC records at this time "
            f"({state['db_error']}). No security telemetry was fabricated."
        )

    if intent == "empty_invalid":
        return "Please enter a cybersecurity question, incident code (e.g., INC-001), or indicator (IP, domain, URL, or SHA-256) to investigate."

    if intent == "prompt_injection_blocked":
        return outputs.get("security_notice", "Prompt injection blocked.")

    if state.get("rbac_blocked"):
        base = f"{state['rbac_blocked']}\n"
        if outputs.get("ioc_analysis"):
            ioc = outputs["ioc_analysis"]
            base += f"Read-only lookup for {ioc['indicator']}: verdict={ioc['verdict']} (confidence={ioc['confidence_category']})."
        return base

    if intent == "greeting_help":
        return (
            "CyberSentinel Security Assistant Ready.\n"
            "You can ask me to:\n"
            "  - Explain cybersecurity concepts (phishing, ransomware, SQL injection, zero-days, MITRE ATT&CK, network hardening)\n"
            "  - Query live SOC telemetry ('How many active incidents do we have?', 'Show today's critical alerts', 'Which assets have the highest risk?')\n"
            "  - Investigate indicators or incidents ('Investigate 185.220.101.44', 'Why was INC-001 classified as critical?', 'Generate report for INC-001')"
        )

    if intent == "dashboard_qa":
        st = outputs.get("dashboard_stats", {})
        incs = outputs.get("active_incidents", [])
        lines = [
            f"[Verified DB Telemetry] Active Incidents: {st.get('active_incidents', 0)} "
            f"(Critical: {st.get('critical_active_incidents', 0)}, Resolved: {st.get('resolved_incidents', 0)}) | "
            f"Total Events: {st.get('total_security_events', 0)} | Pending Human Approvals: {st.get('pending_approvals', 0)}."
        ]
        for i in incs[:5]:
            lines.append(f"  - {i['incident_code']} [{i['severity'].upper()} / {i['status'].upper()}] Risk {i['risk_score']}/100: {i['title']}")
        return "\n".join(lines)

    if intent == "alert_qa":
        alerts = outputs.get("alerts", [])
        if not alerts:
            return "[Verified DB Telemetry] Zero matching security alerts were found for your query."
        lines = [f"[Verified DB Telemetry] Retrieved {len(alerts)} security alert(s):"]
        if outputs.get("note"):
            lines.append(f"Note: {outputs['note']}")
        for a in alerts[:6]:
            lines.append(f"  - {a['event_code']} [{a['severity'].upper()} · origin={a['source_origin']}] {a['title']} (src={a['source_ip'] or 'N/A'})")
        return "\n".join(lines)

    if intent == "asset_qa":
        assets = outputs.get("assets", [])
        if not assets:
            return "[Verified DB Telemetry] No matching protected assets found."
        lines = ["[Verified DB Telemetry] Highest-Risk Protected Assets:"]
        for a in assets[:5]:
            lines.append(f"  - {a['asset_code']} ({a['name']}) | Risk: {a['risk_score']}/100 | Criticality: {a['criticality'].upper()} | Status: {a['status']}")
        return "\n".join(lines)

    if intent == "agent_status_qa":
        statuses = outputs.get("agent_status", [])
        findings = outputs.get("agent_findings", [])
        lines = [f"[Verified DB Telemetry] Latest Agent Executions ({len(statuses)} active agents):"]
        for s in statuses[:7]:
            lines.append(f"  - {s['agent_role']}: {s['status'].upper()} ({s['duration_ms']}ms) — {s['assigned_task']}")
        if findings:
            lines.append("Recent Verified Findings:")
            for f in findings[:4]:
                lines.append(f"  - [{f.get('evidence_id') or 'EVD'}] {f['agent_name']}: {f['title']} ({f['summary']})")
        return "\n".join(lines)

    if intent == "reporting":
        rep = outputs.get("report", {})
        if rep.get("generated"):
            return (
                f"[Verified Report Generated] Incident {rep['incident_code']} investigation PDF is ready: "
                f"{rep['filename']} (endpoint: {rep['pdf_url']})."
            )
        return f"Unable to generate report: {rep.get('error', 'Unknown error')}."

    if intent == "phishing_analysis":
        ml = outputs.get("phishing_ml", {})
        return (
            f"[ML Prediction ({ml.get('prediction_source')})] Classification: {str(ml.get('prediction')).upper()} "
            f"(Probability: {round(float(ml.get('probability', 0)) * 100, 1)}%, Risk Score: {ml.get('risk_score')}/100). "
            f"Domain mismatch: {ml.get('domain_mismatch')}; Keywords: {', '.join(ml.get('keyword_hits', [])) or 'None'}."
        )

    if outputs.get("incident_details"):
        det = outputs["incident_details"]
        inc = det["incident"]
        ml = inc.get("ml_summary") or (det.get("source_event") or {}).get("ml_prediction") or {}
        lines = [
            f"[Verified DB Incident] {inc['incident_code']} — {inc['title']}",
            f"Severity: {inc['severity'].upper()} | Status: {inc['status'].upper()} | Risk Score: {inc['risk_score']}/100 | Confidence: {round(inc['confidence_score']*100, 1)}%",
        ]
        if ml:
            lines.append(f"ML Evaluation: {ml.get('model', ml.get('model_name', 'Classifier'))} -> {ml.get('prediction', ml.get('label', 'evaluated'))}")
        if det.get("findings"):
            lines.append("Agent Findings & Evidence:")
            for f in det["findings"][:4]:
                lines.append(f"  - [{f.get('evidence_id') or 'EVD'} | {f['agent']}] {f['summary']}")
        if det.get("response_actions"):
            lines.append("Recommended Next Actions (Human Approval Required):")
            for a in det["response_actions"]:
                lines.append(f"  - {a['action_code']} [{a['status'].upper()}]: {a['title']} (target={a['target_resource']})")
        return "\n".join(lines)

    if outputs.get("requested_incident_code") and not outputs.get("incident_details"):
        return f"Insufficient evidence: Incident {outputs['requested_incident_code']} was not found in the CyberSentinel database."

    if outputs.get("ioc_analysis"):
        ioc = outputs["ioc_analysis"]
        if ioc["confidence_category"] == "insufficient_evidence":
            return (
                f"Insufficient evidence to determine whether {ioc['indicator_type'].upper()} '{ioc['indicator']}' is malicious. "
                f"No internal matches were found and external providers reported: {', '.join(ioc.get('unavailable_providers', [])) or 'unconfigured'}."
            )
        lines = [
            f"[Threat Intelligence ({ioc['primary_source_type']})] {ioc['indicator_type'].upper()} {ioc['indicator']} -> "
            f"Verdict: {ioc['verdict']} | Confidence: {ioc['confidence_category'].upper()}"
        ]
        for r in ioc.get("local_records", [])[:3]:
            lines.append(f"  - Local ({r['source_type']}): {r['classification']} (severity={r['severity']}, blocked={r['is_blocked']})")
        for e in ioc.get("external_results", [])[:3]:
            lines.append(f"  - External ({e['provider']}): {e.get('reputation')}")
        if ioc.get("related_incidents"):
            lines.append(f"  - Correlated Incidents: {', '.join(ioc['related_incidents'])}")
        return "\n".join(lines)

    if outputs.get("threat_indicators"):
        iocs = outputs["threat_indicators"]
        lines = [f"[Verified DB Telemetry] Persisted Threat Indicators ({len(iocs)}):"]
        for i in iocs:
            lines.append(f"  - [{i['type'].upper()}] {i['value']} -> {i['classification']} (source={i['source_type']}, severity={i['severity']})")
        return "\n".join(lines)

    if intent == "general_cyber_qa" and outputs.get("kb_entry"):
        kb = outputs["kb_entry"]
        defs = "\n".join(f"  - {d}" for d in kb["defenses"])
        return f"{kb['title']}\n\n{kb['explanation']}\n\nRecommended Controls:\n{defs}"

    if outputs.get("workflow_result"):
        wf = outputs["workflow_result"]
        inc = wf.get("incident") or {}
        return (
            f"Multi-Agent Workflow {wf['workflow_run_id']} completed ({len(wf.get('agent_traces', []))} steps). "
            f"Incident: {inc.get('incident_code', 'N/A')} | Severity: {str(inc.get('severity', 'medium')).upper()} | "
            f"Confidence: {str(inc.get('confidence_category', conf_cat)).upper()}."
        )

    return (
        "Insufficient evidence or unrecognized query scope. Try asking about a specific cybersecurity topic "
        "(phishing, ransomware, SQL injection, zero-days, MITRE ATT&CK), live SOC stats, a tracked incident code, "
        "or an IP/domain/URL/hash to investigate."
        + (f" Missing: {'; '.join(missing)}" if missing else "")
    )


def _node_synthesize_response(state: ChatbotState) -> dict[str, Any]:
    intent = state.get("intent", "unknown_out_of_scope")
    outputs = state.get("tool_outputs") or {}
    conf_cat = state.get("confidence_category", "medium")
    missing = state.get("missing_evidence") or []
    content = state.get("content") or ""

    # Never call LLM on blocked injections, empty inputs, or DB outage
    use_llm = intent not in {"empty_invalid", "prompt_injection_blocked", "greeting_help"} and not state.get("db_error") and not state.get("rbac_blocked")
    reply_text = None
    mode_used = "deterministic_fallback"

    if use_llm:
        reply_text, mode_used, _ = llm_client.generate_grounded_reply(
            question=content,
            evidence_context={"intent": intent, "outputs": outputs, "confidence_category": conf_cat, "missing_evidence": missing},
            conversation_history=state.get("conversation_history") or [],
        )

    if not reply_text:
        reply_text = _synthesize_deterministic(state)
        mode_used = "deterministic_fallback"

    # Build structured payload via Pydantic validation
    det = outputs.get("incident_details") or {}
    inc = det.get("incident") or {}
    ev_list: list[str] = []
    for f in det.get("findings", []):
        ev_list.append(f"[{f.get('evidence_id') or 'EVD'} | {f['agent']}] {f['summary']}")
    for i in det.get("indicators", []):
        ev_list.append(f"IOC ({i['type']}): {i['value']} -> {i['classification']} [source={i['source_type']}]")
    if outputs.get("ioc_analysis"):
        for r in outputs["ioc_analysis"].get("local_records", []):
            ev_list.append(f"Local TI ({r['source_type']}): {r['indicator_value']} -> {r['classification']}")

    ml_str = None
    if inc.get("ml_summary"):
        ml = inc["ml_summary"]
        ml_str = f"{ml.get('model', 'ML Classifier')}: {ml.get('prediction', ml.get('label', 'evaluated'))}"
    elif outputs.get("phishing_ml"):
        ml = outputs["phishing_ml"]
        ml_str = f"{ml.get('model_name')}: {ml.get('prediction')} ({round(float(ml.get('probability', 0))*100, 1)}%)"

    structured = ChatbotStructuredResponse(
        intent=intent,
        confidence_category=conf_cat,
        tools_executed=state.get("selected_tools") or [],
        source_distinction={
            "database": "Verified SQL Telemetry" if not state.get("db_error") else "Unavailable",
            "threat_intel": (outputs.get("ioc_analysis") or {}).get("primary_source_type", "local_db"),
            "llm_mode": mode_used,
        },
        missing_evidence=missing,
        incident_summary=f"{inc['incident_code']} — {inc['title']} ({inc['status'].upper()})" if inc else None,
        threat_classification=f"{inc['category'].upper()} | Severity: {inc['severity'].upper()}" if inc else None,
        supporting_evidence=ev_list,
        ml_prediction=ml_str,
        agent_findings=[f"{f['agent']}: {f['summary']}" for f in det.get("findings", [])],
        risk_assessment=f"Risk {inc['risk_score']}/100 ({inc['severity'].upper()})" if inc else None,
        defensive_recommendations=[a["title"] for a in det.get("response_actions", [])],
        required_approvals=[f"{a['action_code']}: {a['title']} [{a['status']}]" for a in det.get("response_actions", [])],
        report_url=(outputs.get("report") or {}).get("pdf_url"),
    ).model_dump()

    return {
        "reply_text": reply_text,
        "structured_payload": structured,
        "model_mode": mode_used,
        "is_fallback": mode_used != "gemini",
    }


def build_chatbot_graph(db: Session):
    g = StateGraph(ChatbotState)
    g.add_node("validate_and_classify", _node_validate_and_classify)
    g.add_node("plan_tools", _node_plan_tools)
    g.add_node("execute_tools", _make_execute_tools_node(db))
    g.add_node("verify_and_calibrate", _node_verify_and_calibrate)
    g.add_node("synthesize_response", _node_synthesize_response)

    g.add_edge(START, "validate_and_classify")
    g.add_edge("validate_and_classify", "plan_tools")
    g.add_edge("plan_tools", "execute_tools")
    g.add_edge("execute_tools", "verify_and_calibrate")
    g.add_edge("verify_and_calibrate", "synthesize_response")
    g.add_edge("synthesize_response", END)
    return g.compile()


def create_chat_session(
    db: Session,
    *,
    user: User,
    title: Optional[str] = None,
    incident_code: Optional[str] = None,
) -> ChatSession:
    inc = None
    if incident_code:
        inc = db.query(Incident).filter(Incident.incident_code == incident_code.upper()).first()

    session_code = f"CHAT-{uuid.uuid4().hex[:8].upper()}"
    mode = "gemini" if llm_client.get_status()["configured"] else "fallback"
    sess = ChatSession(
        session_code=session_code,
        user_id=user.id,
        title=title or (f"{inc.incident_code} Investigation Console" if inc else "SOC Security Assistant Session"),
        incident_id=inc.id if inc else None,
        mode=mode,
    )
    db.add(sess)
    db.flush()

    if inc:
        db.add(
            ChatContext(
                session_id=sess.id,
                context_type="incident",
                reference_id=inc.incident_code,
                context_snapshot_json={"incident_code": inc.incident_code, "severity": inc.severity, "risk_score": inc.risk_score},
            )
        )
    db.commit()
    db.refresh(sess)
    return sess


def process_chat_message(
    db: Session,
    *,
    session: ChatSession,
    user: User,
    content: str,
    incident_code_override: Optional[str] = None,
    force_delegate: bool = False,
) -> dict[str, Any]:
    start = time.perf_counter()

    user_msg = ChatMessage(
        session_id=session.id,
        sender="user",
        content=content,
        model_mode="user",
        is_fallback=False,
    )
    db.add(user_msg)
    db.flush()

    history = [
        {"sender": m.sender, "content": m.content}
        for m in db.query(ChatMessage).filter(ChatMessage.session_id == session.id).order_by(ChatMessage.created_at.desc()).limit(8).all()
    ]
    history.reverse()

    session_inc_code = None
    if session.incident_id:
        inc_row = db.query(Incident).filter(Incident.id == session.incident_id).first()
        session_inc_code = inc_row.incident_code if inc_row else None

    compiled = build_chatbot_graph(db)
    final_state = compiled.invoke(
        {
            "content": content,
            "user_role": user.role.name if user.role else "viewer",
            "user_id": user.id,
            "session_incident_code": session_inc_code,
            "incident_code_override": incident_code_override,
            "force_delegate": force_delegate,
            "conversation_history": history,
        }
    )

    # Update session context if a valid incident was investigated or queried
    det_inc = ((final_state.get("tool_outputs") or {}).get("incident_details") or {}).get("incident")
    if det_inc and session.incident_id != det_inc["id"]:
        session.incident_id = det_inc["id"]
        db.add(
            ChatContext(
                session_id=session.id,
                context_type="incident",
                reference_id=det_inc["incident_code"],
                context_snapshot_json={"incident_code": det_inc["incident_code"], "severity": det_inc["severity"]},
            )
        )

    asst_msg = ChatMessage(
        session_id=session.id,
        sender="assistant",
        content=final_state.get("reply_text", "Unable to process request."),
        structured_payload_json=final_state.get("structured_payload"),
        evidence_refs_json=final_state.get("evidence_refs") or [],
        model_mode=final_state.get("model_mode", "deterministic_fallback"),
        is_fallback=bool(final_state.get("is_fallback", True)),
    )
    db.add(asst_msg)
    db.flush()

    delegated = final_state.get("delegated_agents") or []
    for ag in delegated:
        db.add(
            ChatAgentCall(
                session_id=session.id,
                message_id=asst_msg.id,
                agent_name=ag["agent_name"],
                execution_id=ag.get("execution_id"),
                status=ag["status"],
                summary=ag["summary"],
                duration_ms=ag["duration_ms"],
            )
        )

    db.commit()
    db.refresh(asst_msg)

    return {
        "session_id": session.id,
        "session_code": session.session_code,
        "user_message": {
            "id": user_msg.id,
            "sender": "user",
            "content": user_msg.content,
            "created_at": user_msg.created_at.isoformat(),
        },
        "assistant_message": {
            "id": asst_msg.id,
            "sender": "assistant",
            "content": asst_msg.content,
            "structured_payload": asst_msg.structured_payload_json,
            "evidence_refs": asst_msg.evidence_refs_json or [],
            "model_mode": asst_msg.model_mode,
            "is_fallback": asst_msg.is_fallback,
            "created_at": asst_msg.created_at.isoformat(),
        },
        "delegated_agents": delegated,
        "latency_ms": int((time.perf_counter() - start) * 1000),
    }
