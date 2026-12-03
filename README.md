# CYBERSENTINEL AI

**Autonomous Multi-Agent Cyber Threat Detection, Investigation, Intelligence and Response Platform**

> *Intelligent Defense. Continuous Protection. Human-Controlled Response.*

CyberSentinel AI is a full-stack Security Operations Center (SOC) platform built with **React 18, Vite, Tailwind CSS, Recharts, React Flow, FastAPI, MySQL 8, SQLAlchemy 2.0, Alembic, LangGraph, and Scikit-learn**.

## Core Capabilities

- **20 Integrated SOC Modules & Workspaces**: Security Command Center, AI Agent Command Center, Security Alert Center (with live ingestion & deduplication), CyberSentinel Security Assistant + Voice Intelligence, Phishing Detection Lab, Intrusion Detection Center, Malware Analysis Lab, Threat Intelligence Hub, Investigation Workspace, Attack Chain & IOC Relationship Explorer, Threat Hunting & Vulnerability Prioritization, Incident Response Center, Network Security Map, Datasets & ML Registry, Integration & Provider Health, Analytics & Reports, Asset Protection Center, Audit & Activity Logs, and Administration & Settings (including 20-case accuracy evaluation benchmark).
- **7-Agent LangGraph StateGraph Orchestrator**: Autonomous planning (`AgentTask`), selective conditional routing, parallel fan-out, `self_verification` conflict/missing-evidence checks with follow-up loopback, `EVD-*` evidence attribution, calibrated confidence categories (`high`, `medium`, `low`, `insufficient_evidence`), and user-scoped `InvestigationMemory`.
- **3 Evaluated Scikit-learn ML Pipelines + Model Registry**:
  - Phishing Classifier (`RandomForestClassifier` compared against `GradientBoostingClassifier` & `LogisticRegression`)
  - Intrusion Anomaly Detector (`IsolationForest` fit strictly on normal samples + supervised `RandomForestClassifier` comparison)
  - Malware Static Classifier (`RandomForestClassifier` compared against `ExtraTreesClassifier` & `GradientBoostingClassifier`; strictly non-executing)
  - Full held-out metrics (`Accuracy`, `Precision`, `Recall`, `F1`, `ROC-AUC`, `PR-AUC`, `FPR`, `FNR`, `Brier Score`, 5-fold CV) + drift monitoring.
- **11 Threat Intelligence Connectors**: VirusTotal, AbuseIPDB, AlienVault OTX, GreyNoise, PhishTank, OpenPhish, URLhaus, MalwareBazaar, ThreatFox, NIST NVD, and CISA KEV with TTL caching, exponential backoff, provider health telemetry, and honest offline/demo fallbacks.
- **LangGraph Security Assistant & Voice Intelligence**: 19+ backend tools, prompt-injection guardrails, Gemini provider abstraction + deterministic fallback, and browser Web Speech API STT/TTS (metadata-only persistence; zero raw audio stored).
- **Human-Controlled Response & PDF Reporting**: Containment actions always require `admin`/`analyst` approval (`ResponseApproval` + `AuditLog`), and ReportLab generates 6-section incident PDF reports.

## Windows PowerShell Quick Start (`D:\CyberSentinelAI`)

### 1. Create MySQL 8 Database
```powershell
mysql -u root -p -e "CREATE DATABASE IF NOT EXISTS cybersentinel_ai CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
```

### 2. Backend Setup, Migration, Training & Seeding
```powershell
cd D:\CyberSentinelAI\backend
Copy-Item .env.example .env   # if not already present; edit MySQL credentials & optional API keys
D:\CyberSentinelAI\venv\Scripts\python.exe -m alembic upgrade head
D:\CyberSentinelAI\venv\Scripts\python.exe -m app.ml.training.train_all
D:\CyberSentinelAI\venv\Scripts\python.exe -m app.database.seed
D:\CyberSentinelAI\venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 3. Frontend Setup (`D:\CyberSentinelAI\frontend`)
```powershell
cd D:\CyberSentinelAI\frontend
npm.cmd install
npm.cmd run dev
```

### 4. Verification & Evaluation Commands
```powershell
# Backend Phase 2-13 unit, regression, evaluation & E2E tests
cd D:\CyberSentinelAI\backend
D:\CyberSentinelAI\venv\Scripts\python.exe -m pytest tests/test_phase2_schema_and_seed.py tests/test_phase3_events.py tests/test_phase4_5_datasets_ml.py tests/test_phase6_7_ti_agents.py tests/test_phase8_9_chatbot_voice.py tests/test_phase10_operations_pdf.py tests/test_phase12_13_e2e.py -v -p no:langsmith

# Full ASGI HTTP suite (run in standard Windows PowerShell outside sandbox)
D:\CyberSentinelAI\venv\Scripts\python.exe -m pytest tests/test_cybersentinel.py -v

# Frontend verification & production build
cd D:\CyberSentinelAI\frontend
npm.cmd test
npm.cmd run build
```

### 5. Demo Accounts
| Role | Username | Password |
|---|---|---|
| Admin | `admin` | `SentinelAdmin!2026` |
| Security Analyst | `analyst` | `SentinelAnalyst!2026` |
| Viewer | `viewer` | `SentinelViewer!2026` |

See [DEMO_GUIDE.md](docs/DEMO_GUIDE.md) for the complete 16-step live demonstration script.
