# SentinelAI — AI-Powered Cybersecurity SOC Platform

SentinelAI is an end-to-end **AI Engineering & Defensive Security Operations Center (SOC)** platform combining MITRE ATT&CK correlation rules, an **Isolation Forest + Statistical Ensemble ML anomaly detector**, **Hybrid Sparse+Dense Vector RAG**, an **evidence-grounded AI Investigation Agent** with Human-in-the-Loop governance, **automated AI/ML Evals**, and a **React + TypeScript SOC Command UI**.

> See [docs/ai-engineering-changelog.md](docs/ai-engineering-changelog.md) for a detailed breakdown of all AI/ML, Security, and Frontend additions, and [docs/architecture.md](docs/architecture.md) for the system design.

## Key Capabilities

1. **MITRE ATT&CK Rule Engine (`backend/app/detection/`)**
   - `DET-001` (`T1110.001`): Repeated Failed Login Detection
   - `DET-002` (`T1110.003`): Multiple Username Targeting / Password Spraying
   - `DET-003` (`T1078`): Successful Login After Repeated Failures
   - `DET-004` (`T1548.003`): Privileged Sudo & Escalation Activity
   - `DET-005` (`T1059`): Suspicious Process & LOLBin Execution
   - `DET-006` (`T1589.002`): Invalid User Enumeration Burst
2. **Ensemble Behavioral ML Anomaly Radar (`backend/app/ai/ml_model.py`, `anomaly_detector.py`)**
   - Combines an unsupervised `scikit-learn` `IsolationForest` (`n_estimators=150`, `StandardScaler`) with population Z-scores and Shannon entropy across 8 behavioral entity features (`burst_velocity`, `failure_ratio`, `priv_ratio`, `off_hours_ratio`, `suspicious_ratio`, `avg_entropy`, `distinct_targets`, `success_after_failure`).
3. **Hybrid Sparse + Dense Vector RAG (`backend/app/ai/rag_knowledge.py`)**
   - Fuses **BM25** lexical scoring and **TF-IDF + TruncatedSVD (LSA)** cosine similarity via **Reciprocal Rank Fusion (RRF)** over MITRE ATT&CK playbooks, containment policies, and local `docs/*.md`.
4. **Grounded AI SOC Investigator & Copilot (`backend/app/ai/investigator.py`)**
   - Reconstructs attack timelines, cites exact `#event_id` records, retrieves RAG playbooks, and enforces Human-in-the-Loop approval on all containment actions. Works offline via `sentinelai-local-reasoner-v1` or connects to any OpenAI-compatible LLM (`SENTINELAI_LLM_API_KEY`).
5. **Automated AI/ML Evals (`backend/app/ai/evals.py`)**
   - Evaluates held-out Isolation Forest **Precision / Recall / F1 / ROC-AUC / Confusion Matrix**, Hybrid RAG **Recall@3 & MRR**, and Investigator **Citation Precision & HITL Compliance**.
6. **Security & Auth (`backend/app/security.py`)**
   - Supports **HMAC-SHA256 JWT** user authentication (`admin`, `analyst`), write-only collector key (`SENTINELAI_INGEST_API_KEY`), local lab `X-API-Key`, and sliding-window rate limiting.

---

## 1. Local Quickstart (Windows PowerShell)

### Terminal 1 — Start Backend
```powershell
cd SentinelAI\backend
..\..\.venv\Scripts\Activate.ps1
Copy-Item .env.example .env -ErrorAction SilentlyContinue
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
Swagger API Docs: `http://127.0.0.1:8000/docs`

### Terminal 2 — Start Frontend
```powershell
cd SentinelAI\frontend
npm install
npm run dev
```
Open **`http://127.0.0.1:5173`**.
- **SOC Overview**: Click **Simulate** on any Red-Team attack scenario (`SSH Brute Force -> Compromise`, `Password Spray`, `Windows LOLBin`) to generate telemetry, alerts, and ML scores instantly.
- **Auth / JWT**: Use **Auth / JWT** in the sidebar to sign in as `analyst` / `SentinelAnalyst!2026` (or `admin` / `SentinelAdmin!2026`) or use the default local `X-API-Key` (`change-this-local-lab-key`).
- **AI / ML Evals**: Inspect live Isolation Forest Confusion Matrix, RAG Recall@3/MRR, and Citation Precision metrics.

## 2. Run Automated Tests & Evals
```powershell
cd SentinelAI\backend
..\..\.venv\Scripts\python.exe -m tests.tests_detection
..\..\.venv\Scripts\python.exe -m unittest tests.test_detection_flow -v
```

## Security & Trust Boundaries
- Local prototype defaults to `127.0.0.1`. Before exposing to any external network, deploy behind HTTPS, replace default secrets (`SENTINELAI_JWT_SECRET`, `SENTINELAI_API_KEY`, default passwords), and migrate SQLite to PostgreSQL.
- AI-generated conclusions are strictly advisory; containment actions require explicit human analyst approval.
