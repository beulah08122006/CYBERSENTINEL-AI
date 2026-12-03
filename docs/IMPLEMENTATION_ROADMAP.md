# CYBERSENTINEL AI — Implementation Roadmap (Phases 1–14)

This roadmap sequences all repairs and upgrades from the Phase 1 audit (`docs/PROJECT_AUDIT.md`) so every existing working module is preserved while delivering complete autonomous multi-agent cybersecurity operations.

---

## Phase 1: Existing Project Audit & Root-Cause Analysis (Completed)
- Inspect entire backend, frontend, ML pipelines, DB migrations, scripts, and runtime environment.
- Document architecture, working vs. broken modules, root causes (chatbot, real-time WS, agents, ML, security), and file modification plan in `docs/PROJECT_AUDIT.md`.

## Phase 2: Backend, Database, and API Repairs
- **Schema Upgrade (`entities.py` + Alembic `0002`):** Add the 14 missing tables (`permissions`, `agent_tasks`, `threat_intelligence_sources`, `intelligence_sync_logs`, `response_approvals`, `datasets`, `dataset_versions`, `dataset_records_metadata`, `model_registry`, `model_training_runs`, `model_evaluations`, `model_predictions`, `model_drift_events`, `voice_session_metadata`) and provenance/evidence columns (`source_origin`, `event_hash`, `evidence_id`, `verification_status`, `confidence_category`, `mitre_techniques`).
- **Seeder Upgrade (`seed.py`):** Idempotently seed permissions, TI provider entries, dataset/model registry baselines, and voice/evaluation metadata without breaking existing seeded incidents/users.

## Phase 3: Real-Time Event Ingestion & Processing
- **WebSocket Security & Heartbeats (`main.py`, `websocket.py`):** Require valid JWT on `/ws/soc` (query param `token`), add server heartbeat ping, and broadcast on alert, IOC, asset, agent, incident, and response updates.
- **Event Ingestion Router (`app/api/routes/events.py`):** Implement `POST /api/events/ingest`, `POST /api/events/import`, and `POST /api/events/demo-trigger` with unique IDs, SHA-256 deduplication, provenance labels (`real`, `imported`, `test`, `demo`), automatic incident correlation, and live WS broadcast.
- **Frontend WS + Polling Fallback (`SocSocketContext.jsx`, `SocLayout.jsx`, SOC pages):** Connect WS only when authenticated, add automatic polling fallback when WS is disconnected, and subscribe key pages (`AgentCommandCenter`, `AlertCenter`, `IncidentResponseCenter`, `InvestigationWorkspace`, `NetworkMap`, `ThreatIntelHub`) to live events.

## Phase 4: Dataset Ingestion & Data Quality Management
- **Dataset Engineering Service (`app/services/dataset_service.py`):** Build schema validation, deduplication, missing-value handling, label normalization, class imbalance diagnostics, time/group/stratified split guarantees, and provenance tracking.
- **Curated & Public Feed Support:** Support UCI Phishing / PhishTank / URLhaus URLs, CIC-IDS / UNSW-NB15 network flow schemas, EMBER / BODMAS static PE schemas, and NVD / CISA KEV / MITRE ATT&CK / CAPEC knowledge corpora (with offline reproducible samples when network is unavailable).
- **Dataset APIs (`app/api/routes/datasets.py`):** Expose dataset listing, ingestion, quality audit, version history, and split verification.

## Phase 5: ML Model Training, Testing, & Evaluation
- **Upgraded Training Pipelines (`app/ml/training/`):** Compare multiple algorithms (e.g., Random Forest vs Gradient Boosting / Logistic Regression for phishing & malware; Isolation Forest + supervised classifier for intrusion).
- **Honest Held-Out Evaluation:** Compute Accuracy, Precision, Recall, F1, Confusion Matrix, ROC-AUC, PR-AUC, FPR, FNR, per-class metrics, Brier calibration score, and cross-validation.
- **Model Registry, Drift & Retraining (`ml_engine.py`, `app/api/routes/models.py`):** Persist runs, evaluations, predictions, and drift checks to MySQL; expose `/api/models/*` for comparison, drift status, and retraining.

## Phase 6: Threat Intelligence Integrations
- **Provider Connector Framework (`app/services/threat_intel/`):** Unified connector interface with timeouts, exponential backoff retries, rate-limit handling, TTL caching, response validation, and source attribution.
- **Supported Providers:** VirusTotal, AbuseIPDB, AlienVault OTX, GreyNoise, URLhaus, MalwareBazaar, ThreatFox, PhishTank, OpenPhish, NVD, CISA KEV (plus clearly labeled `simulated_intel` demo mode when API keys are absent).
- **Provider Health API (`app/api/routes/intelligence.py`):** Expose `/api/intelligence/providers`, sync triggers, multi-provider IOC lookup, and masked configuration status (zero key exposure).

## Phase 7: LangGraph Multi-Agent Orchestration
- **Dynamic Autonomous Planner & Self-Verification (`orchestrator.py`, `specialists.py`):** Upgrade `CentralOrchestrator` to inspect payload/evidence, generate a visible investigation plan, conditionally select only needed specialist agents, execute independent agents in parallel, verify evidence completeness/conflicts, and loop back if needed.
- **Registered Executable Tools (`app/agents/tools.py`):** Give all 7 agents real Python tools (IOC extractor, lexical URL analyzer, safe attachment metadata inspector, multi-provider TI lookup, event/asset correlator, MITRE ATT&CK mapper, explainable risk calculator, response planner).
- **Evidence & Confidence Standards:** Attach unique `EVD-...` IDs, timestamps, verification status, and calibrated confidence categories (`high`, `medium`, `low`, `insufficient_evidence`). Persist `agent_tasks` and `investigation_memory` safely.

## Phase 8: Accurate Application-Aware Chatbot
- **LangGraph Chatbot Pipeline (`app/chatbot/`):** Input validation & prompt-injection guard -> Auth/RBAC -> Intent & entity extraction (incidents, IPs, domains, URLs, hashes, assets, agents, general concepts) -> Tool & DB retrieval -> Agent delegation when needed -> Evidence verification & confidence calibration -> LLM Provider abstraction (Gemini w/ timeout/retry/token tracking + rich deterministic SOC knowledge & DB synthesizer) -> Persistence.
- **19+ Executable Chatbot Tools (`app/chatbot/tools.py`):** `get_dashboard_stats`, `get_active_incidents`, `search_incidents`, `get_incident_details`, `search_alerts`, `lookup_indicator`, `analyse_ip`, `analyse_domain`, `analyse_url`, `analyse_file_hash`, `analyse_phishing_email`, `get_agent_status`, `get_agent_findings`, `get_asset_details`, `get_network_events`, `get_model_prediction`, `start_investigation`, `create_response_recommendation`, `generate_incident_report`.
- **Console UI Upgrade (`SecurityAssistantConsole.jsx`):** Add Stop button, Clear conversation with confirmation, active tool/agent execution badges, confidence & evidence drawers, error retry, and zero sticky-incident bugs.

## Phase 9: Voice Assistant — CyberSentinel Voice Intelligence
- **Frontend Voice Controls (`VoiceControls.jsx`):** Browser Web Speech API (`SpeechRecognition` push-to-talk & conversational mode, transcript preview/edit, language selector, mic permission & unsupported-browser handling) + `SpeechSynthesis` (play/pause/resume/stop, voice/speed/volume/mute controls reading the exact displayed answer).
- **Backend Metadata (`app/api/routes/voice.py`):** Persist `voice_session_metadata` (duration, language, mode, transcript reference) without storing raw audio.

## Phase 10: Advanced Cybersecurity Operations
- **Attack Chain & MITRE ATT&CK Reconstruction:** Map correlated events/findings to MITRE ATT&CK techniques without fabricating stages.
- **Threat Hunting Workspace & Unified IOC Graph:** Multi-faceted query engine across events, indicators, assets, and timestamps + interactive IOC-Incident-Asset-Alert-Technique graph.
- **Explainable Risk Scoring, Correlation, Vulnerability Prioritization & Predictive Analytics:** Documented risk formula breakdown, automated alert-to-incident correlation rules, CISA KEV + NVD asset-matched vulnerability prioritization, and explicitly labeled trend estimates.
- **Enhanced PDF Reports (`pdf_generator.py`):** Include ML predictions, TI provider sources, evidence IDs, MITRE techniques, and full approval audit history.

## Phase 11: Frontend Integration & Design Improvements
- Add Modules 15–20 (`DatasetModelRegistryPage`, `ThreatHuntingPage`, `ProviderHealthPage`, `AttackChainExplorerPage`, plus integrated `VoiceIntelligence` inside `SecurityAssistantConsole`).
- Wire live WS updates across SOC views, add bundle code-splitting (`React.lazy`), and maintain crisp dark-navy SOC styling.

## Phase 12: Authentication, Authorization & Security Hardening
- Enforce JWT on `/ws/soc`, add HTTP security headers middleware, harden file upload validation (magic bytes/size checks), enforce prompt-injection rejection/escaping, and verify RBAC across all new and existing routes.

## Phase 13: End-to-End Testing & Chatbot Accuracy Evaluation
- Expand `pytest` suite covering auth, RBAC, ingestion, WS, datasets, ML, TI providers, 7-agent LangGraph, PDF reports, voice metadata, and full 16-step E2E phishing scenario.
- Implement 20-category Chatbot Regression Suite + labeled Accuracy Evaluation harness (intent accuracy, tool selection, retrieval precision/recall, hallucination rate, ML calibration) exposed in Admin UI.
- Add frontend Vitest/unit tests (and Playwright smoke checks if browser binary available).

## Phase 14: Hackathon Demonstration & Documentation
- Finalize `README.md`, `docs/ARCHITECTURE.md`, `docs/DATABASE_DESIGN.md`, `docs/DEMO_GUIDE.md`, and `docs/DEVELOPMENT_PROGRESS.md` with exact Windows PowerShell startup, seeding, training, and test commands.
