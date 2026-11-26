# CYBERSENTINEL AI — System Architecture

## 1. High-Level Topology

```
[ React 18 + Vite + Tailwind + React Flow + Recharts ]
        |  HTTPS REST (JWT Bearer)        |  WebSocket (/ws/soc)
        v                                 v
[ FastAPI + Uvicorn + SlowAPI Rate Limiter + RBAC Middleware ]
        |
        +---> [ LangGraph StateGraph Orchestrator (7 Agents) ]
        |        |-- Detection Agent
        |        |-- Phishing Analysis Agent
        |        |-- Threat Intelligence Agent
        |        |-- Investigation Agent
        |        |-- Risk Assessment Agent
        |        |-- Response Agent (Human-in-the-loop gate)
        |        +-- Central Orchestrator (Routing, Parallelism, Retries)
        |
        +---> [ CyberSentinel Security Assistant ]
        |        |-- Intent & Entity Router
        |        |-- Authorized DB Context Retriever
        |        |-- LangGraph Specialist Delegation
        |        +-- Google Gemini API / Deterministic Rule Fallback
        |
        +---> [ Scikit-learn ML Engine (Joblib) ]
        |        |-- Model 1: Phishing Random Forest
        |        |-- Model 2: Intrusion Isolation Forest
        |        +-- Model 3: Malware Random Forest
        |
        +---> [ ReportLab PDF Generator ]
        |
        v
[ MySQL 8.0 (cybersentinel_ai) via SQLAlchemy 2.0 + Alembic ]
```

## 2. Seven-Agent LangGraph Orchestration Design

- **Shared Typed State (`CyberSentinelState`)**: `TypedDict` tracking `task_id`, `trigger_type`, `source_payload`, `incident_id`, `security_event_id`, `extracted_indicators`, `ml_result`, `detection_output`, `phishing_output`, `threat_intel_output`, `investigation_output`, `risk_output`, `response_output`, `agent_traces`, `errors`, `retry_count`, and `final_summary`.
- **Conditional Routing**:
  - `central_orchestrator_entry` -> `detection_agent`
  - Conditional branch from `detection_agent`:
    - If phishing/email task -> `phishing_agent` + `threat_intel_agent` (parallel fan-out)
    - If intrusion/malware/IOC task -> `threat_intel_agent`
  - Fan-in -> `investigation_agent` -> `risk_assessment_agent` -> `response_agent` -> `central_orchestrator_finalize`
- **Resilience & Persistence**: Every node wraps execution in retry-aware error capture and writes an `agent_executions` row and `agent_findings` row to MySQL, emitting live WebSocket updates (`agent_status`, `investigation_progress`).

## 3. Human-Controlled Response Safety Model

- Agents **never** autonomously block IPs, disable accounts, or isolate hosts.
- The `Response Agent` creates `response_actions` records with `status = 'pending_approval'`.
- Only authenticated `admin` or `analyst` roles can approve or reject actions via `POST /api/responses/{id}/approve` or `/reject`.
- `viewer` role is strictly read-only on response actions and administrative controls.
- Every decision writes an immutable `audit_logs` record with actor, role, IP, timestamp, and justification.

## 4. Machine Learning Pipeline

- All 3 models are trained from deterministic, reproducible datasets generated/stored in `backend/app/ml/datasets/`, split cleanly (`train_test_split(..., stratify=...)` without leakage), evaluated on held-out test sets (Precision, Recall, F1, Confusion Matrix), and persisted via `joblib` alongside `model_metrics.json`.
- Inference services return `prediction_source: "ml_model"` when artifacts are loaded, and `"rule_fallback"` if artifacts are unavailable, never fabricating accuracy or pretending fallback output came from a trained model.
