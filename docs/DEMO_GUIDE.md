# CYBERSENTINEL AI — Hackathon Demonstration Guide (16-Step E2E Scenario)

This walkthrough demonstrates the complete autonomous multi-agent cybersecurity workflow **without requiring paid external API keys** (all simulated external threat intel is transparently labeled `simulated_intel`).

## Demo Accounts
| Role | Username | Password | Capabilities |
|---|---|---|---|
| **Admin** | `admin` | `SentinelAdmin!2026` | Full platform control, settings, user RBAC, TI provider toggles, containment approvals |
| **Security Analyst** | `analyst` | `SentinelAnalyst!2026` | Event ingestion, ML labs, 7-agent dispatch, threat hunting, containment approvals, PDF reports |
| **Viewer** | `viewer` | `SentinelViewer!2026` | Read-only SOC observability & report viewing (mutations/approvals denied with `403` + audit log) |

---

## 16-Step Live Investigation Script

1. **Event Ingestion:** Open **Phishing Detection Lab** (`/phishing`), click **Load Spear-Phish Demo Sample**, ensure **Trigger 7-Agent LangGraph Investigation** is checked, and submit.
2. **Detection Agent:** Detection Agent classifies the event and extracts sender domain, URL, and relay IP (`185.220.101.44`).
3. **Phishing Analysis Agent:** Inspects Sender vs. Reply-To domain mismatch, lexical URL features (non-HTTPS, brand typosquatting), and attachment metadata (strictly non-executing).
4. **ML Prediction:** Phishing Random Forest returns classification, probability, risk score, and feature importance (`prediction_source: ml_model`).
5. **Threat Intelligence Agent:** Correlates extracted indicators against local/configured TI providers, preserving explicit provenance (`simulated_intel` vs `internal_telemetry` vs `verified_external`).
6. **Investigation Agent:** Correlates historical telemetry, queries scoped `InvestigationMemory`, and maps observed vectors to MITRE ATT&CK (`T1566.002`).
7. **Risk Assessment Agent:** Computes explainable composite risk score (`ml_component + threat_intel_component + asset_criticality_exposure + correlation_component`) after `self_verification` checks.
8. **Response Agent:** Queues containment recommendations (`block_domain_and_ip`, `revoke_sessions`) with `status = pending_approval` (never auto-executed).
9. **Central Orchestrator:** Consolidates findings, `AgentTask` plan steps, `EVD-*` evidence IDs, and final summary.
10. **Database Persistence:** All records persist atomically to MySQL 8 across `security_events`, `incidents`, `agent_executions`, `agent_tasks`, `agent_findings`, `investigation_logs`, `investigation_memory`, `response_actions`, and `audit_logs`.
11. **Real-Time Dashboard:** **Security Command Center** (`/`), **AI Agent Command Center** (`/agents`), and **Security Alert Center** (`/alerts`) refresh automatically over authenticated WebSocket `/ws/soc` (or 15s polling fallback).
12. **Chatbot Investigation:** Open **Security Assistant** (`/assistant`) and ask: `"Why was INC-001 classified as critical?"` (or the newly created incident code). Verify grounded evidence, ML prediction, and confidence category.
13. **Voice Intelligence:** Click **Speak** in the Voice Intelligence bar (Chrome/Edge), ask `"What should I do next?"`, edit/submit the transcript, and listen to the `SpeechSynthesis` response.
14. **Human Approval:** Open **Incident Response Center** (`/responses`), review the queued action, enter audit notes, and click **Approve**.
15. **Audit Trail:** Verify immutable `AuditLog` and `ResponseApproval` entries in **Audit & Activity Logs** (`/audit`).
16. **PDF Investigation Report:** Open **Investigation Workspace** (`/investigations`) or **Analytics & Reports** (`/analytics`) and click **Export PDF Report** to download the full 6-section ReportLab investigation PDF.
