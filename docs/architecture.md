# SentinelAI Architecture

## System Overview
SentinelAI is an AI-powered defensive Security Operations Center (SOC) platform that unifies deterministic threat detection, unsupervised machine learning anomaly detection, hybrid sparse/dense RAG, evidence-grounded AI incident investigation, and human-in-the-loop (HITL) containment governance.

```
[Windows / Linux Collectors] ─(X-API-Key / Ingest Key)─> [FastAPI Ingestion & Auth]
                                                                 │
                                                          [SQLite Storage]
                                                                 │
          ┌──────────────────────────────┬───────────────────────┴──────────────────────┐
          ▼                              ▼                                              ▼
[MITRE Rule Engine]        [Ensemble Behavioral ML]                        [Hybrid RAG Store]
 (DET-001..DET-006)        (IsolationForest + Z-Score/Entropy)       (BM25 + TF-IDF SVD + RRF)
          │                              │                                              │
          └──────────────────────────────┴───────────────────────┬──────────────────────┘
                                                                 ▼
                                                [Grounded AI SOC Investigator]
                                             (Cites #event_id, proposes HITL actions)
                                                                 │
                                                                 ▼
                                                [React + TypeScript SOC UI]
                                          (Overview, Triage, ML Radar, Copilot, AI Evals)
```

## Shared Event Contract (`SecurityEvent`)
- `timestamp`: ISO-8601 UTC
- `source`: `linux | windows | application | network | lab`
- `event_type`: namespaced event name (e.g. `linux.ssh_login_failed`, `windows.process_created`)
- `host`: endpoint hostname
- `username`: optional account name
- `src_ip`: optional source IP address
- `message`: human-readable event message
- `raw`: original source record, when available

## Core Engineering Layers
1. **Rule-Based Detection (`app/detection/`)**: Six MITRE ATT&CK-mapped correlation rules (`DET-001` to `DET-006`) with SHA-256 alert fingerprinting for idempotent deduplication.
2. **ML Anomaly Detection (`app/ai/ml_model.py`, `app/ai/anomaly_detector.py`)**: Unsupervised `scikit-learn` `IsolationForest` (`n_estimators=150`, `StandardScaler`) trained on benign baseline telemetry and combined with population Z-scores and Shannon entropy across 8 engineered entity features.
3. **Hybrid RAG (`app/ai/rag_knowledge.py`)**: Dual retrieval combining BM25 lexical scoring with TF-IDF + `TruncatedSVD` dense cosine similarity fused via Reciprocal Rank Fusion (RRF) over MITRE ATT&CK playbooks and local `docs/*.md`.
4. **AI Investigation Agent (`app/ai/investigator.py`)**: Reconstructs chronological attack chains, binds conclusions to exact `event_id`s, and supports offline deterministic reasoning (`sentinelai-local-reasoner-v1`) or external OpenAI-compatible LLMs (`SENTINELAI_LLM_API_KEY`).
5. **Automated AI/ML Evals (`app/ai/evals.py`)**: Continuously benchmarks held-out ML Precision/Recall/F1/ROC-AUC, Hybrid RAG Recall@3 & MRR, and Investigator citation precision / HITL compliance.
6. **Security & Auth (`app/security.py`)**: Dual authentication (`HMAC-SHA256 JWT` with PBKDF2 user auth & roles, plus write-only `INGEST_API_KEY` for collectors) and sliding-window rate limiting.

## Trust Boundaries
- Collectors are endpoint-side read-only tools.
- AI-generated conclusions are strictly advisory and must cite underlying event IDs.
- All containment actions require explicit human SOC analyst approval before execution.
