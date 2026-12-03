# CYBERSENTINEL AI — System Architecture

## 1. High-Level Topology

```
[ React 18 + Vite + Tailwind + React Flow + Recharts + Web Speech API ]
        |  HTTPS REST (JWT Bearer)        |  WebSocket (/ws/soc?token=JWT)
        v                                 v
[ FastAPI + Uvicorn + Security Headers Middleware + SlowAPI + RBAC ]
        |
        +---> [ LangGraph Multi-Agent Orchestrator (7 Specialized Agents) ]
        |        |-- Central Orchestrator (Autonomous Plan, Selective Routing, Self-Verification Loop)
        |        |-- Detection Agent
        |        |-- Phishing Analysis Agent
        |        |-- Threat Intelligence Agent (11 Providers + Local DB Correlation)
        |        |-- Investigation Agent (Timeline, MITRE ATT&CK, Asset/Event Correlation)
        |        |-- Risk Assessment Agent (Explained Weighted Impact Breakdown)
        |        +-- Response Agent (Human-Controlled Approval Gate -> ResponseApproval)
        |
        +---> [ LangGraph Security Assistant + Voice Intelligence ]
        |        |-- Guardrail & Intent Classifier (Prompt-Injection Detection + Entity Extraction)
        |        |-- Dynamic Multi-Tool Router (19+ DB / ML / TI / Hunting / Workflow Tools)
        |        |-- Google Gemini LLM Provider / Honest Deterministic Grounded Fallback
        |        +-- Web Speech API STT/TTS + VoiceSessionMetadata (No Raw Audio Stored)
        |
        +---> [ Scikit-learn ML Engine + Dataset & Registry Hub (Joblib) ]
        |        |-- Phishing Classifier (RF / GradientBoosting / LogisticRegression comparison)
        |        |-- Intrusion Detector (IsolationForest + supervised validation)
        |        |-- Malware Classifier (RF / ExtraTrees / LogisticRegression comparison)
        |        +-- Dataset Lineage, Prediction Logging & Feature-Shift Drift Monitoring
        |
        +---> [ Threat Intelligence Hub (11 Provider Connectors) ]
        |        |-- VirusTotal, AbuseIPDB, AlienVault OTX, GreyNoise, PhishTank,
        |        |   OpenPhish, URLhaus, MalwareBazaar, ThreatFox, NVD, CISA KEV
        |        +-- TTL Cache, Exponential Backoff, Rate-Limit Tracking, Sync Logs
        |
        +---> [ Advanced SOC Operations & Enriched ReportLab PDF Generator ]
        |        |-- Threat Hunting, Attack Chain Reconstruction, KEV Asset Prioritization,
        |        |   Predictive Trend Estimates (Labeled), Evaluation Benchmark Harness
        |
        v
[ MySQL 8.0 (cybersentinel_ai — 34 Relational Tables) via SQLAlchemy 2.0 + Alembic ]
```

## 2. Seven-Agent LangGraph Orchestration Design

- **Shared Typed State (`CyberSentinelState`)**: `TypedDict` in `backend/app/agents/schemas.py` tracking `task_id`, `trigger_type`, `source_payload`, `incident_id`, `security_event_id`, `plan` (`InvestigationPlan` + `AgentTask` persistence), `extracted_indicators`, `ml_result`, `detection_output`, `phishing_output`, `threat_intel_output`, `investigation_output`, `risk_output`, `response_output`, `evidence_items` (`EVD-*` records), `conflicts_detected`, `missing_evidence`, `verification_passed`, `loop_count`, `agent_traces`, `errors`, and `final_summary`.
- **Autonomous Planning & Selective Routing** (`backend/app/workflows/orchestrator.py`):
  - `central_orchestrator_entry` builds an `InvestigationPlan` and persists `agent_tasks` rows, selecting only the specialists required for the trigger (`phishing`, `intrusion`, `malware`, `ioc`, or `general`) instead of running every agent blindly.
  - Conditional routing dispatches `detection_agent`, selective `phishing_agent` + `threat_intel_agent` fan-out, `investigation_agent`, and `self_verification`.
  - `self_verification` checks for insufficient evidence or conflicting signals and triggers one targeted follow-up loopback before `risk_assessment_agent` -> conditional `response_agent` (skipped when confidence is `insufficient_evidence` with zero indicators/events) -> `central_orchestrator_finalize` (including scoped `InvestigationMemory` persistence).
- **Resilience & Persistence**: Nodes record `agent_executions`, `agent_findings` (with `evidence_id`, `verification_status`, `confidence_category`), and `agent_tasks` in SQL while emitting real-time WebSocket updates (`agent_status`, `investigation_progress`).

## 3. Real-Time Event Ingestion & WebSocket Model

- `backend/app/services/event_service.py` and `/api/events` (`ingest`, `import`, `test-trigger`, `list`) perform SHA-256 deduplication (`event_hash`), track `source_origin` (`real`, `imported`, `test`, `demo`), execute ML auto-scoring, correlate into incidents, and broadcast updates over `/ws/soc`.
- `/ws/soc` validates JWT bearer tokens (`token` query parameter), maintains 25-second server heartbeats, and pairs with `SocSocketContext.jsx` 15-second authenticated polling fallback when sockets are offline.

## 4. Human-Controlled Response Safety Model & Hardening

- Agents **never** autonomously block IPs, disable accounts, or isolate hosts.
- The `Response Agent` creates `response_actions` records with `status = 'pending_approval'`.
- Only authenticated `admin` or `analyst` roles can approve or reject actions via `POST /api/responses/{id}/approve` or `/reject`, creating both a `ResponseApproval` row and an immutable `audit_logs` record.
- `viewer` role is strictly read-only on response actions, agent execution triggers, dataset/model mutations, and administrative controls.
- `backend/app/main.py` enforces HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store` on `/api`), JWT secret checks, and file upload size/content validation (`400`/`413`) in `labs.py` and `datasets.py`.

## 5. Machine Learning & Dataset Pipeline

- `backend/app/services/dataset_service.py` validates schemas, deduplicates rows, performs median imputation, normalizes labels, computes SHA-256 checksums, and persists `datasets`, `dataset_versions`, and `dataset_records_metadata`.
- All 3 training pipelines (`train_phishing.py`, `train_intrusion.py`, `train_malware.py`) use stratified splits without test leakage, compare multiple algorithms, log `ModelRegistry`, `ModelTrainingRun`, and `ModelEvaluation` metrics (`roc_auc`, `pr_auc`, `fpr`, `fnr`, `brier_score`, `per_class_metrics`, 5-fold train CV), record `ModelPrediction` inference telemetry, and surface `ModelDriftEvent` alerts on feature/distribution shift.
- Inference returns `prediction_source: "ml_model"` when artifacts are loaded and honestly falls back to `"rule_fallback"` when artifacts are unavailable.
