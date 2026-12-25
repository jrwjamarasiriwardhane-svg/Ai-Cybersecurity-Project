# SentinelAI — AI/ML & Security Engineering Changelog

This document summarizes the upgrades added to elevate SentinelAI to a Senior AI/ML Engineering & Cybersecurity portfolio project.

## 1. Real Machine Learning Pipeline (`backend/app/ai/ml_model.py`, `anomaly_detector.py`)
- Replaced rule-only heuristics with a **`scikit-learn` `IsolationForest` + `StandardScaler`** anomaly classifier trained on benign baseline telemetry across 8 engineered behavioral features:
  `burst_velocity`, `failure_ratio`, `priv_ratio`, `off_hours_ratio`, `suspicious_ratio`, `avg_entropy`, `distinct_targets`, `success_after_failure`.
- Combined Isolation Forest outlier scoring (`iforest_score`) with statistical Z-score & Shannon entropy (`statistical_score`) into an explainable ensemble score (`0–100`) with human-readable `contributing_factors`.
- Added held-out stratified evaluation reporting **Precision, Recall, F1-Score, ROC-AUC, and Confusion Matrix (`TP, FP, TN, FN`)**.

## 2. Hybrid Sparse + Dense Vector RAG (`backend/app/ai/rag_knowledge.py`)
- Upgraded from lexical-only retrieval to **Hybrid RAG**:
  - **Sparse**: BM25 scoring with MITRE/tag boosting.
  - **Dense**: `TfidfVectorizer` + `TruncatedSVD` (LSA) cosine similarity embeddings.
  - **Fusion**: Reciprocal Rank Fusion (`RRF`) combining both rankings.
- Expanded MITRE ATT&CK & SOC Runbook corpus with `T1490` (Inhibit System Recovery / Ransomware Precursor) and `T1021.004` (SSH Lateral Movement).

## 3. Automated AI & ML Evals Suite (`backend/app/ai/evals.py`, `GET /api/v1/ai/evals`)
- Built an automated evaluation harness measuring:
  - **ML Classifier**: Precision, Recall, F1-Score, ROC-AUC, Confusion Matrix.
  - **RAG Retrieval**: `Top-1 Accuracy`, `Recall@3`, and `Mean Reciprocal Rank (MRR)` across 8 SOC benchmark queries.
  - **Agent Grounding**: `Citation Precision` (verifying every cited `#event_id` exists in SQLite) and `HITL Compliance Rate`.

## 4. Security Hardening (`backend/app/security.py`, `backend/app/api/routes/auth.py`)
- Added **PBKDF2-HMAC-SHA256** password verification and **HMAC-SHA256 JWT** tokens (`POST /api/v1/auth/login`, `GET /api/v1/auth/me`) with role-based claims (`admin`, `analyst`, `collector`) and token expiration.
- Added separate write-only `SENTINELAI_INGEST_API_KEY` support for telemetry collectors (`POST /api/v1/events`).
- Added in-memory **Sliding-Window Rate Limiting** on API and AI endpoints to prevent brute-force and LLM quota exhaustion.

## 5. Expanded Detection Rules & AI SOC Agent (`backend/app/detection/`, `investigator.py`, `simulator.py`)
- Added `DET-004` (`T1548.003` Sudo Privilege Abuse), `DET-005` (`T1059` LOLBin Execution), and `DET-006` (`T1589.002` Invalid User Enumeration).
- Added AI Investigator (`POST /api/v1/ai/investigate/{alert_id}`), interactive AI SOC Copilot (`POST /api/v1/ai/ask`), and Red-Team Attack Simulator (`POST /api/v1/soc/simulator/run`).

## 6. React + TypeScript SOC Command UI (`SentinelAI/frontend`)
- Built a 6-tab dark-mode SOC Command Center:
  - **SOC Overview**, **Alerts & AI Triage**, **ML Anomaly Radar**, **Telemetry Logs**, **AI Copilot & RAG**, and **AI / ML Evals**.
- Added **JWT Analyst Login + X-API-Key** auth drawer in the sidebar.
