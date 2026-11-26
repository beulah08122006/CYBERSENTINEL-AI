# CYBERSENTINEL AI

**Autonomous Multi-Agent Cyber Threat Detection, Investigation, Intelligence and Response System**

> *Intelligent Defense. Continuous Protection. Human-Controlled Response.*

CyberSentinel AI is a full-stack enterprise Security Operations Center (SOC) platform built with React, FastAPI, MySQL 8, Scikit-learn, LangGraph, and Google Gemini (with deterministic offline/demo mode fallback).

## Key Capabilities

- **14 Dedicated SOC Modules**: Security Command Center, AI Agent Command Center, Phishing Detection Lab, Intrusion Detection Center, Malware Analysis Lab, Threat Intelligence Hub, Investigation Workspace, Incident Response Center, Network Security Map, Security Alert Center, Analytics & Reports, Asset Protection Center, Audit & Activity Logs, and Administration & Settings.
- **7-Agent LangGraph Orchestration**: Central Orchestrator coordinating Detection, Phishing Analysis, Threat Intelligence, Investigation, Risk Assessment, and Response agents with shared typed state, conditional routing, parallel branches, retries, and full MySQL persistence.
- **3 Real Scikit-learn ML Models**:
  - Phishing Detection (Random Forest Classifier)
  - Intrusion Anomaly Detection (Isolation Forest)
  - Malware Static Classification (Random Forest Classifier)
- **CyberSentinel Security Assistant**: SOC analyst console grounded in live database records, incident context, LangGraph agent delegation, Gemini reasoning, and deterministic rule-based fallback.
- **Human-Controlled Response**: Sensitive containment/blocking/isolation actions require explicit analyst/admin approval and are recorded in immutable audit logs.
- **PDF Reporting**: Server-side ReportLab incident & analytics reports.

## Project Structure (`D:\CyberSentinelAI`)

```
CyberSentinelAI/
├── frontend/
│   └── src/
│       ├── agents/          # Agent workflow & telemetry components
│       ├── assets/          # Asset inventory & criticality views
│       ├── charts/          # Recharts SOC visualizations
│       ├── chatbot/         # CyberSentinel Security Assistant console
│       ├── components/      # Shared enterprise SOC UI primitives
│       ├── contexts/        # Auth, Theme/Settings, Live WebSocket contexts
│       ├── hooks/           # Custom hooks (polling, WS, auth, filters)
│       ├── investigations/  # Evidence timelines & attack path components
│       ├── layouts/         # SOC shell (sidebar, top command bar)
│       ├── network/         # React Flow network topology components
│       ├── pages/           # 14 dedicated SOC module pages + Login
│       ├── services/        # Axios API client & endpoint services
│       └── utils/           # Formatting, severity helpers, validators
├── backend/
│   ├── app/
│   │   ├── agents/          # 7 specialized agent implementations
│   │   ├── api/routes/      # FastAPI REST & WebSocket routers
│   │   ├── chatbot/         # Assistant engine, intent router, Gemini + fallback
│   │   ├── core/            # Config, logging, rate limiting
│   │   ├── database/        # SQLAlchemy engine, session, seeders
│   │   ├── ml/
│   │   │   ├── datasets/    # Labeled training/evaluation datasets
│   │   │   ├── models/      # Serialized Joblib models & metrics JSON
│   │   │   ├── services/    # Inference services with model health checks
│   │   │   └── training/    # Reproducible ML training & eval scripts
│   │   ├── models/          # 19 SQLAlchemy relational models
│   │   ├── reports/         # ReportLab PDF generators
│   │   ├── schemas/         # Pydantic v2 request/response schemas
│   │   ├── security/        # JWT, bcrypt hashing, RBAC dependencies
│   │   ├── services/        # Business logic & persistence services
│   │   ├── workflows/       # LangGraph StateGraph orchestration
│   │   └── main.py          # FastAPI entrypoint & WebSocket hub
│   ├── alembic/             # Database migrations
│   ├── tests/               # Pytest unit & integration suites
│   ├── requirements.txt
│   └── .env.example
├── scripts/                 # Windows PowerShell helper scripts
└── docs/                    # Architecture, Design System, DB Design, Progress
```

## Windows PowerShell Quick Start

All commands run from `D:\CyberSentinelAI` unless noted.

### 1. Create MySQL 8 Database
```powershell
mysql -u root -p -e "CREATE DATABASE IF NOT EXISTS cybersentinel_ai CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
```

### 2. Backend Setup (`D:\CyberSentinelAI\backend`)
```powershell
cd D:\CyberSentinelAI\backend
python -m venv D:\CyberSentinelAI\venv
D:\CyberSentinelAI\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
# Edit .env with your MySQL credentials (and optional GEMINI_API_KEY)
alembic upgrade head
python -m app.ml.training.train_all
python -m app.database.seed
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 3. Frontend Setup (`D:\CyberSentinelAI\frontend`)
```powershell
cd D:\CyberSentinelAI\frontend
npm.cmd install
npm.cmd run dev
```

### 4. Demo Accounts (Seeded in Demo Mode)
| Role | Username | Password |
|---|---|---|
| Admin | `admin` | `SentinelAdmin!2026` |
| Security Analyst | `analyst` | `SentinelAnalyst!2026` |
| Viewer | `viewer` | `SentinelViewer!2026` |
