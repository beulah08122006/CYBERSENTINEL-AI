# CYBERSENTINEL AI — Phase 1 Full Project Audit & Root-Cause Analysis

**Audit Date:** 2026-11-26  
**Project Root:** `D:\CyberSentinelAI`  
**Audit Scope:** Complete static & runtime inspection of backend (`FastAPI`, `SQLAlchemy`, `Alembic`, `LangGraph`, `Scikit-learn`), frontend (`React 18`, `Vite`, `Tailwind`, `Recharts`, `@xyflow/react`), database schema, ML artifacts, scripts, and tests prior to Phase 2+ upgrades.

---

## 1. Existing Project Architecture

```text
[ Frontend: React 18 + Vite + Tailwind + Recharts + @xyflow/react ]
   |-- AuthContext (JWT in localStorage -> /api/auth/*)
   |-- SocSocketContext (WebSocket /ws/soc — unauthenticated)
   |-- 15 Pages (14 SOC Modules + LoginPage) + Slide-over SecurityAssistantConsole
   v
[ Backend: FastAPI + Uvicorn + SlowAPI + SQLAlchemy 2.0 + Alembic ]
   |-- app/api/routes/* (auth, dashboard, agents, labs, intelligence, incidents, responses, network, operations, chat)
   |-- app/workflows/orchestrator.py (LangGraph StateGraph: 7 agent nodes)
   |-- app/agents/specialists.py (Detection, Phishing, ThreatIntel, Investigation, Risk, Response, CentralOrchestrator)
   |-- app/chatbot/assistant_service.py (Intent regex + DB context + Gemini / deterministic fallback)
   |-- app/ml/ (MLEngine + 3 synthetic-trained Joblib models: Phishing RF, Intrusion IF, Malware RF)
   |-- app/reports/pdf_generator.py (ReportLab PDF export)
   v
[ Database: MySQL 8 (cybersentinel_ai) — 19 tables via 0001_initial_schema.py ]
```

### Runtime & Environment Baseline Observed
- **Python Environment:** `D:\CyberSentinelAI\venv\Scripts\python.exe` (Python 3.13.15, FastAPI 0.165.0, LangGraph 1.2.24, LangChain 1.5.2, Scikit-learn 1.9.1, SQLAlchemy 2.1.9).
- **Backend `.env`:** `DEMO_MODE=True`, MySQL configured for `127.0.0.1:3306/cybersentinel_ai`, `GEMINI_API_KEY` is **empty** (`<EMPTY>`).
- **Frontend Build (`npm.cmd run build`):** Passes cleanly in 31.82s (`dist/assets/index-fric9-IY.js` 939.74 kB; bundle size >500 kB warning).
- **Empty Placeholder Directories:** `backend/app/services/`, `frontend/src/agents/`, `frontend/src/assets/`, `frontend/src/charts/`, `frontend/src/hooks/`, `frontend/src/investigations/`, `frontend/src/network/` exist as empty folders.
- **Test Execution Note:** In the restricted execution sandbox, `127.0.0.1:3306` MySQL returns `[WinError 10013]` and `asyncio.run` / `TestClient` hangs due to sandbox socket/IOCP restrictions, while direct synchronous SQLite DB + bcrypt + ML training/inference scripts succeed (`14.46s` setup + `2.81s` ML training). Full ASGI `TestClient` and MySQL tests must be executed outside the sandbox or in standard Windows PowerShell.

---

## 2. Working Modules & Preserved Assets

The following modules have genuine, functional foundations that **must be preserved and upgraded**, not replaced:

1. **Authentication & RBAC Core (`app/security/auth.py`, `app/api/routes/auth.py`, `AuthContext.jsx`, `LoginPage.jsx`):**
   - `bcrypt` password hashing (`rounds=12`), JWT HS256 token creation/validation, `require_roles("admin", "analyst")`, `audit_logs` recording on login success/failure, logout, and RBAC denial.
   - Demo accounts (`admin`, `analyst`, `viewer`) seeded idempotently in `app/database/seed.py`.
2. **19-Table Relational Schema & Alembic Migration (`app/models/entities.py`, `alembic/versions/0001_initial_schema.py`):**
   - Clean InnoDB/UTF8MB4 schema covering `roles`, `users`, `assets`, `security_events`, `incidents`, `agent_executions`, `agent_findings`, `threat_indicators`, `investigation_logs`, `response_actions`, `audit_logs`, `network_nodes`, `network_connections`, `notifications`, `application_settings`, `chat_sessions`, `chat_messages`, `chat_context`, and `chat_agent_calls`.
3. **SOC Enterprise UI Shell & 14 Pages (`frontend/src/layouts/SocLayout.jsx`, `frontend/src/pages/*`):**
   - Authentic midnight-navy SOC visual system (`#070D18`, `#0E192B`, `#1B2D47`, `#22D3EE`, tabular numerals) with no generic SaaS fluff.
   - Real DB-backed rendering in Command Center, Agent Command Center (`@xyflow/react` DAG), Phishing Lab, Intrusion Center, Malware Lab, Threat Intel Hub, Investigation Workspace, Incident Response Center, Network Map, Alert Center, Analytics & Reports, Asset Protection, Audit Logs, and Admin Settings.
4. **Human-Controlled Response Approval Gate (`app/api/routes/responses.py`, `IncidentResponseCenterPage.jsx`):**
   - Agents only create `pending_approval` rows; `approve`, `reject`, and `investigate` actions enforce `admin`/`analyst` RBAC and write `InvestigationLog` + `AuditLog` entries.
5. **Static-Only Malware Inspection (`app/ml/services/ml_engine.py`, `app/api/routes/labs.py`):**
   - Safely hashes bytes in-memory (capped at 2 MB), computes Shannon entropy, extracts static strings, and never executes uploaded files.
6. **ReportLab PDF Export (`app/reports/pdf_generator.py`, `/api/reports/{incident_id}/pdf`):**
   - Generates real downloadable PDFs persisted to `app/reports/generated/`.

---

## 3. Broken, Incomplete, or Non-Compliant Modules

1. **CyberSentinel Security Assistant (`app/chatbot/assistant_service.py`, `SecurityAssistantConsole.jsx`):** Fails on general cybersecurity questions outside 4 keywords, fails on dashboard/asset/agent/alert queries, fails to investigate raw IPs/domains/URLs/hashes, suffers from sticky session incident override, and lacks LangGraph orchestration, tool calling, prompt-injection defense, and voice intelligence.
2. **Real-Time Event Ingestion & Live Updates (`main.py`, `websocket.py`, `SocSocketContext.jsx`, pages):** `/ws/soc` is unauthenticated, no generic event ingestion pipeline exists, several mutating endpoints do not broadcast, and 13 of 14 SOC pages ignore WebSocket events and lack polling fallback.
3. **Multi-Agent Orchestration (`workflows/orchestrator.py`, `agents/specialists.py`):** Static routing (only branches on phishing vs non-phishing), no dynamic planner, no external TI tools, no evidence verification/conflict checks, no confidence categories, and no `agent_tasks` tracking.
4. **Datasets & ML Engine (`app/ml/training/*.py`, `ml_engine.py`):** All 3 models are trained on 100% synthetic `np.random` CSVs (causing inflated 99.67% / 97.6% accuracy); missing real/public dataset ingestion, schema validation, deduplication, ROC-AUC/PR-AUC/FPR/FNR/calibration, cross-validation, drift monitoring, and DB-backed Dataset/Model Registry.
5. **External Threat Intelligence & Vulnerability Feeds:** Zero real provider connectors (VirusTotal, AbuseIPDB, OTX, GreyNoise, PhishTank, OpenPhish, URLhaus, MalwareBazaar, ThreatFox, NVD, CISA KEV), no caching/backoff, and no Provider Health UI.
6. **Voice Intelligence:** Completely absent (no STT, no TTS, no voice conversation mode, no `voice_session_metadata` table).
7. **Advanced SOC Operations & Modules 15–20:** Missing Dataset Management & Model Registry UI, Threat Hunting Workspace, Integration & Provider Health UI, full Attack Chain (MITRE ATT&CK) + unified IOC Relationship Explorer, explainable risk-scoring breakdown, predictive trend estimates, and automated alert-to-incident correlation.
8. **Security & Testing Gaps:** Unauthenticated WebSocket, missing prompt injection guardrail, missing security response headers, missing incident/session scoping checks on some read endpoints, and only 3 backend tests (zero chatbot regression tests, zero accuracy evaluation benchmark, zero frontend tests).

---

## 4. Exact Root Causes of Chatbot Failures

1. **Severely Limited Intent Classifier (`assistant_service.py:85-105`):** `_classify_intent()` only checks 5 branches (`investigate`, `incident_qa`, `threat_intel_qa`, `operations_qa`, `general_cyber_qa`). Questions like *"How many active incidents do we have?"*, *"Which assets have the highest risk?"*, *"What did the Threat Intelligence Agent discover?"*, *"Show the latest agent executions"*, or *"Analyse domain evil.com"* do not match any specific route and fall into `general_cyber_qa`.
2. **4-Entry Hardcoded Knowledge Base (`assistant_service.py:29-82`):** `CYBER_KB` only recognizes `"phishing"`, `"ransomware"`, `"brute"`, and `"malware"`. Common questions (*"What is SQL injection?"*, *"What is an IP address?"*, *"Explain zero-day vulnerabilities"*, *"What is MITRE ATT&CK?"*, *"How can I secure my network?"*) hit lines 550–553 and return the exact same canned fallback string.
3. **Sticky Session Incident Context Bug (`assistant_service.py:333-337, 380, 503`):** Once `session.incident_id` is populated (or if the user selects an incident), `if incident:` runs unconditionally on line 380 and `if structured and context_bundle.get("incident_context"):` runs first in `_build_deterministic_reply()` (line 503). Consequently, asking *"What is phishing?"* or *"How many active incidents do we have?"* inside an incident session returns the incident summary instead of answering the user's question!
4. **Broken Non-Incident Investigations (`assistant_service.py:335-345`):** `if incident and (force_delegate or parsed["intent"] == "investigate"):` only executes `run_multi_agent_workflow` when an `Incident` row is attached. Asking *"Investigate 185.220.101.44"* or *"Check this URL"* either attaches the *most recent unrelated incident* (line 337) or runs zero investigation tools.
5. **Missing Entity Extractors & Tool Layer:** `assistant_service.py` only has `INCIDENT_CODE_RE` and `IP_RE` (no domain, URL, SHA-256, email, or asset extractors) and has **zero** callable backend tools (`get_dashboard_stats`, `analyse_ip`, `analyse_domain`, `analyse_url`, `analyse_file_hash`, `get_agent_status`, `get_asset_details`, etc.).
6. **Silent LLM Provider Failures (`assistant_service.py:237-261`):** `_try_gemini_response` uses `google.generativeai` without timeout, retry/backoff, rate-limit handling, token monitoring, or structured output validation, and swallows all exceptions (`except Exception: pass`).
7. **No Prompt Injection Defense or Uncertainty Calibration:** Untrusted email/log/user inputs are not scanned for prompt injection; confidence is never mapped to `High` / `Medium` / `Low` / `Insufficient evidence`.

---

## 5. Exact Root Causes of Real-Time Failures

1. **Unauthenticated WebSocket & Pre-Login Connection (`main.py:65-77`, `SocSocketContext.jsx:11-20`):** `/ws/soc` performs `ws_manager.connect(websocket)` with zero JWT verification. On the frontend, `SocSocketProvider` connects immediately on app mount (even on `/login`) without sending a token.
2. **Missing Event Ingestion Pipeline:** There is no `/api/events/ingest` endpoint for manual submissions, log imports, configured sensors, or approved test generators; no duplicate detection (`event_hash` / deduplication window); and no `source_origin` provenance field (`real`, `imported`, `test`, `demo`) on `security_events`.
3. **Incomplete Event Broadcasts:** Mutating routes `/api/alerts/{id}/status` (`network.py:133`), `/api/intelligence/indicators` (`intelligence.py:71, 113`), and asset updates do not emit WebSocket events.
4. **Frontend Listeners Missing on 13/14 Pages (`SocSocketContext.jsx`, `pages/*`):** Only `SecurityCommandCenterPage.jsx` watches `lastEvent`. All other pages (`AgentCommandCenterPage`, `SecurityAlertCenterPage`, `IncidentResponseCenterPage`, `InvestigationWorkspacePage`, `NetworkSecurityMapPage`, `ThreatIntelligenceHubPage`) remain stale after backend events until manually refreshed, and have no polling fallback when WebSocket disconnects.
5. **No Server Heartbeat / Connection Health Metadata:** `websocket.py` never sends server heartbeats or tracks authenticated user sessions.

---

## 6. Missing Agentic Capabilities

1. **Dynamic Autonomous Planning:** `central_orchestrator_entry` only checks `if trigger == "phishing"` and otherwise executes a fixed chain (`detection -> threat_intel -> investigation -> risk -> response -> finalize`). It cannot skip unneeded agents, dynamically pick tools, or display an explicit investigation plan before/during execution.
2. **Iterative Evidence Verification & Loopback:** The orchestrator never checks for missing or conflicting evidence after `investigation_agent` or `risk_assessment_agent` and cannot trigger a follow-up enrichment pass.
3. **Evidence-Based Reasoning Records:** Findings lack unique Evidence IDs (`EVD-...`), explicit source attribution, timestamps, and verification status (`verified`, `partial`, `conflicting`, `unverified`).
4. **Confidence-Aware Decision Making:** Agents emit raw floats (`0.75`, `0.86`) without `High` / `Medium` / `Low` / `Insufficient Evidence` categories, and never report insufficient evidence.
5. **Real Executable Tools per Agent:** Agents call inline DB queries and heuristics rather than registered, auditable tools (e.g., external TI connectors, URL lexical analyzer, safe attachment metadata inspector, MITRE ATT&CK mapper, correlated asset/event search).
6. **Agent Task Tracking & Timeout/Backoff:** Missing `agent_tasks` table; `_execute_with_retry` has no per-agent timeout or exponential backoff.
7. **Controlled Investigation Memory:** No dedicated user/scope-isolated investigation memory retrieval & retention policy.

---

## 7. Missing Datasets and Model Components

1. **Synthetic-Only Training Data (`app/ml/training/*.py`):** `phishing_dataset.csv`, `intrusion_dataset.csv`, and `malware_dataset.csv` are generated with `np.random.default_rng`, producing unrealistic metrics (`99.67%` phishing accuracy, `97.6%` malware accuracy) that do not reflect real-world generalization.
2. **Missing Real/Public Dataset Ingestion Pipelines:**
   - Phishing: URL/email feature pipelines compatible with UCI Phishing, PhishTank/OpenPhish feeds, and Enron-style legitimate corpora.
   - Intrusion: Network flow & behavioral ingestion compatible with CIC-IDS2017 / UNSW-NB15 / TON_IoT / NSL-KDD schemas.
   - Malware: Static PE/metadata feature ingestion compatible with EMBER / BODMAS / safe static metadata schemas.
   - Vulnerability & Threat Knowledge: NVD CVE, CISA KEV, MITRE ATT&CK, and MITRE CAPEC ingestion.
3. **Missing Data Engineering & Quality Controls:** No schema validation, deduplication, missing-value imputation, label normalization, class imbalance handling (`class_weight` / resampling), dataset versioning, provenance tracking, or leakage-guarded time/group splits.
4. **Missing Evaluation Metrics & Model Comparison:** `train_*.py` lack ROC-AUC, PR-AUC, FPR, FNR, per-class precision/recall/F1, calibration metrics (Brier score), k-fold cross-validation, and baseline model comparison (e.g., Logistic Regression / Gradient Boosting vs Random Forest).
5. **Missing DB Model Registry & Drift Monitoring:** Missing `datasets`, `dataset_versions`, `dataset_records_metadata`, `model_registry`, `model_training_runs`, `model_evaluations`, `model_predictions`, and `model_drift_events` tables, retraining API, and drift staleness alerts.

---

## 8. Missing Backend Endpoints & Database Tables

### Missing Database Tables (vs. Section 14)
Currently **19** tables exist. **14** required tables are missing:
1. `permissions` (normalized permission catalog alongside `roles`)
2. `agent_tasks`
3. `threat_intelligence_sources`
4. `intelligence_sync_logs`
5. `response_approvals` (dedicated approval history/decisions alongside `response_actions`)
6. `datasets`
7. `dataset_versions`
8. `dataset_records_metadata`
9. `model_registry`
10. `model_training_runs`
11. `model_evaluations`
12. `model_predictions`
13. `model_drift_events`
14. `voice_session_metadata`
*(Plus `source_origin` / `event_hash` columns on `security_events`, and `evidence_id` / `verification_status` / `confidence_category` fields on `agent_findings`.)*

### Missing Backend Endpoints
- **Events:** `POST /api/events/ingest`, `POST /api/events/import`, `POST /api/events/demo-trigger`
- **Datasets & ML Governance:** `/api/datasets` (list, ingest, validate, quality), `/api/models` (registry, metrics, evaluations, drift, retrain, compare)
- **Threat Intel Providers:** `/api/intelligence/providers` (list/health, configure, sync, lookup IOC across providers)
- **Threat Hunting & Attack Chains:** `/api/hunting/query`, `/api/incidents/{id}/attack-chain`, `/api/intelligence/graph`, `/api/risk/explain/{incident_id}`, `/api/analytics/predictive`, `/api/vulnerabilities/prioritize`
- **Voice Intelligence:** `POST /api/voice/sessions`, `GET /api/voice/sessions` (metadata only, no raw audio storage)
- **Admin Evaluations:** `/api/admin/evaluations` (chatbot regression & accuracy evaluation results)

---

## 9. Security Problems Identified

1. **CRITICAL — Unauthenticated WebSocket (`main.py:65`):** `/ws/soc` allows unauthenticated clients to receive live security events, incident updates, and response approvals.
2. **HIGH — Missing Prompt Injection Detection (`assistant_service.py`):** No sanitization/detection layer before routing user or untrusted email/log text to tools, agents, or Gemini.
3. **HIGH — Lack of Incident/Session Resource Authorization Checks:** While `chat_sessions` filters by `user_id`, `incidents`, `investigations`, `alerts`, and `reports` lack fine-grained resource access/ownership or sensitivity checks, and `/api/admin/settings` is readable by `viewer` (mitigated partially by `***REDACTED***` on `is_secret`, but non-secret system config should be restricted or clearly scoped).
4. **MEDIUM — Missing HTTP Security Headers:** FastAPI lacks `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and strict CSP headers.
5. **MEDIUM — File Upload Validation (`labs.py:230`):** `/api/malware/analyze` reads up to 2 MB without validating `Content-Length` upfront or rejecting empty/oversized payloads with HTTP 413.
6. **LOW — Default/Weak Secret Handling Check:** `config.py` ships a static fallback `JWT_SECRET_KEY`; needs startup warning when `APP_ENV=production` or default key is active.

---

## 10. Files Requiring Modification & Estimated Complexity

| Area | Files to Modify / Create | Complexity | External Requirements |
|---|---|---|---|
| **DB & Migrations (Phase 2)** | `app/models/entities.py`, `alembic/versions/0002_*.py`, `app/database/seed.py` | Medium | MySQL 8 running locally (`127.0.0.1:3306`) |
| **Event Ingestion & WS (Phase 3)** | `app/main.py`, `app/core/websocket.py`, `app/api/routes/events.py`, `SocSocketContext.jsx` | Medium | None |
| **Datasets & Data Eng (Phase 4)** | `app/services/dataset_service.py`, `app/api/routes/datasets.py`, `app/ml/datasets/*` | High | Optional internet to fetch public feeds (PhishTank/URLhaus/NVD/CISA KEV); offline curated fallback included |
| **ML Engine & Eval (Phase 5)** | `app/ml/training/*.py`, `app/ml/services/ml_engine.py`, `app/api/routes/models.py` | High | `scikit-learn`, `pandas`, `numpy`, `joblib` (installed) |
| **Threat Intel Connectors (Phase 6)** | `app/services/threat_intel/*`, `app/api/routes/intelligence.py` | High | Optional API keys (`VT_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `GREYNOISE_API_KEY`); works offline via public feeds/demo fallback |
| **LangGraph 7-Agent System (Phase 7)** | `app/agents/schemas.py`, `app/agents/tools.py`, `app/agents/specialists.py`, `app/workflows/orchestrator.py` | Very High | Optional `GEMINI_API_KEY` |
| **Accurate SOC Chatbot (Phase 8)** | `app/chatbot/*`, `app/api/routes/chat.py`, `SecurityAssistantConsole.jsx` | Very High | Optional `GEMINI_API_KEY`; works offline via deterministic + tool-grounded engine |
| **Voice Intelligence (Phase 9)** | `frontend/src/chatbot/VoiceControls.jsx`, `app/api/routes/voice.py` | Medium | Browser Web Speech API (`SpeechRecognition` / `speechSynthesis`) |
| **Advanced Ops & UI (Phases 10–11)** | `app/services/hunting_service.py`, `app/reports/pdf_generator.py`, new pages (`DatasetModelRegistryPage`, `ThreatHuntingPage`, `ProviderHealthPage`, `AttackChainExplorerPage`) | High | None |
| **Security Hardening (Phase 12)** | `app/security/*`, `app/main.py`, `app/api/routes/*` | Medium | None |
| **Testing & Eval (Phase 13)** | `backend/tests/*`, `backend/tests/eval_chatbot.py`, `frontend/src/__tests__/*` | High | `pytest`, `httpx`; optional Playwright |
