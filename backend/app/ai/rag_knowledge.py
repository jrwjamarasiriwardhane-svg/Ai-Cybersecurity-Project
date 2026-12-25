import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity


KNOWLEDGE_DOCUMENTS: list[dict[str, Any]] = [
    {
        "id": "RB-T1110-001",
        "title": "MITRE T1110.001 — Brute Force: Password Guessing",
        "category": "MITRE ATT&CK / Credential Access",
        "mitre_id": "T1110.001",
        "tags": ["ssh", "brute force", "failed login", "DET-001", "password guessing", "linux"],
        "content": (
            "Adversaries systematically guess passwords for a known account (e.g., admin, root) "
            "via SSH or Windows RDP/SMB. Triage steps: (1) Verify source IP reputation and whether "
            "it belongs to an authorized corporate VPN or jump host. (2) Check if any subsequent "
            "successful logon occurred from the same source IP. (3) Inspect failed attempt cadence. "
            "Containment: Temporarily block offending source IP at host firewall/fail2ban, enforce "
            "key-based SSH authentication, and disable direct root SSH login."
        ),
    },
    {
        "id": "RB-T1110-003",
        "title": "MITRE T1110.003 — Password Spraying & Username Enumeration",
        "category": "MITRE ATT&CK / Credential Access",
        "mitre_id": "T1110.003",
        "tags": ["password spray", "multiple usernames", "DET-002", "DET-006", "enumeration", "invalid user"],
        "content": (
            "Adversaries test one or a few common passwords across many usernames from a single IP "
            "to evade per-account lockout thresholds. Triage steps: (1) Enumerate all targeted accounts "
            "and check whether any are privileged or service accounts. (2) Correlate with invalid-user "
            "probes (DET-006). Containment: Rate-limit authentication endpoints, isolate offending IP, "
            "and trigger password resets for any targeted accounts that logged in from unusual locations."
        ),
    },
    {
        "id": "RB-T1078",
        "title": "MITRE T1078 — Valid Accounts / Post-Brute-Force Compromise",
        "category": "SOC Playbook / Critical Compromise",
        "mitre_id": "T1078",
        "tags": ["compromise", "successful login after failures", "DET-003", "initial access", "credential theft"],
        "content": (
            "A successful authentication immediately following repeated failed login attempts strongly "
            "indicates credential compromise rather than routine user typo. Immediate SOC response: "
            "(1) Revoke active SSH/RDP sessions and rotate credentials/keys for the compromised account. "
            "(2) Audit all post-login commands (`sudo`, process creation, cron/scheduled tasks, new SSH keys). "
            "(3) Check for lateral movement to adjacent hosts from the compromised machine."
        ),
    },
    {
        "id": "RB-T1548-003",
        "title": "MITRE T1548.003 — Sudo & Privilege Escalation Runbook",
        "category": "SOC Playbook / Privilege Escalation",
        "mitre_id": "T1548.003",
        "tags": ["sudo", "privilege escalation", "DET-004", "shadow", "visudo", "special_privileges"],
        "content": (
            "Unauthorized or anomalous privileged command execution such as reading `/etc/shadow`, "
            "modifying `/etc/sudoers`, adding local users, or spawning reverse shells via sudo indicates "
            "post-exploitation privilege escalation. Response: (1) Capture process tree and parent PID. "
            "(2) Isolate the host from sensitive subnets pending forensic review. (3) Audit `/etc/sudoers`, "
            "`~/.ssh/authorized_keys`, and newly created accounts."
        ),
    },
    {
        "id": "RB-T1059",
        "title": "MITRE T1059 — Suspicious Process & LOLBin Execution",
        "category": "SOC Playbook / Execution & Defense Evasion",
        "mitre_id": "T1059",
        "tags": ["powershell", "encodedcommand", "certutil", "rundll32", "lolbin", "DET-005", "windows"],
        "content": (
            "Living-off-the-Land Binaries (LOLBins) such as encoded PowerShell (`-EncodedCommand`), "
            "`certutil -urlcache`, `mshta`, `rundll32`, or `vssadmin delete shadows` are commonly used "
            "for payload staging, defense evasion, and ransomware preparation. Response: (1) Decode Base64 "
            "or obfuscated command arguments safely in a sandbox. (2) Quarantine dropped binaries and capture "
            "SHA-256 hashes. (3) Isolate affected Windows endpoint if shadow copies or C2 staging is confirmed."
        ),
    },
    {
        "id": "RB-T1490",
        "title": "MITRE T1490 — Inhibit System Recovery (Ransomware Precursor)",
        "category": "SOC Playbook / Impact & Ransomware",
        "mitre_id": "T1490",
        "tags": ["ransomware", "vssadmin", "shadow copies", "backup", "recovery", "windows"],
        "content": (
            "Deleting Volume Shadow Copies (`vssadmin delete shadows`), disabling Windows Recovery, or "
            "stopping backup services is a high-fidelity indicator of imminent ransomware encryption. "
            "Immediate action: Isolate host from network shares (SMB), preserve volatile memory if possible, "
            "and block lateral movement accounts across domain controllers."
        ),
    },
    {
        "id": "RB-T1021-004",
        "title": "MITRE T1021.004 — Remote Services: SSH Lateral Movement",
        "category": "MITRE ATT&CK / Lateral Movement",
        "mitre_id": "T1021.004",
        "tags": ["lateral movement", "ssh", "pivoting", "internal ip", "bastion"],
        "content": (
            "Attackers who compromise a bastion or developer workstation frequently pivot via SSH to "
            "internal database or production servers using stolen SSH keys or cached credentials. "
            "Hunt by correlating outbound SSH connections from newly compromised hosts to internal subnets."
        ),
    },
    {
        "id": "RB-SOC-HITL",
        "title": "SentinelAI Human-in-the-Loop Containment Policy",
        "category": "Governance & Trust Boundaries",
        "mitre_id": "GOV-001",
        "tags": ["approval", "containment", "human in the loop", "policy", "advisory"],
        "content": (
            "Per SentinelAI architecture trust boundaries, AI-generated conclusions are strictly advisory "
            "and must cite exact telemetry event IDs. Destructive or network-altering containment actions "
            "(blocking IPs, disabling accounts, isolating hosts, terminating processes) require explicit "
            "human SOC analyst approval before execution."
        ),
    },
]


def _tokenize(text: str) -> list[str]:
    return re.findall(r"[a-z0-9_.-]+", text.lower())


class HybridSecurityRAGStore:
    """
    Hybrid Sparse + Dense Vector RAG Store combining:
    1) BM25 sparse lexical scoring
    2) Dense semantic embeddings via TF-IDF + TruncatedSVD (LSA) cosine similarity
    3) Reciprocal Rank Fusion (RRF) for unified ranking
    """

    def __init__(self):
        self.documents = list(KNOWLEDGE_DOCUMENTS)
        self._load_workspace_docs()
        self._build_indices()

    def _load_workspace_docs(self):
        docs_dir = Path(__file__).resolve().parents[3] / "docs"
        if not docs_dir.exists():
            return
        for md_file in docs_dir.glob("*.md"):
            try:
                text = md_file.read_text(encoding="utf-8", errors="ignore").strip()
                if text:
                    self.documents.append({
                        "id": f"DOC-{md_file.stem.upper()}",
                        "title": f"SentinelAI Doc: {md_file.name}",
                        "category": "Local Architecture & Rule Docs",
                        "mitre_id": "INTERNAL",
                        "tags": [md_file.stem, "sentinelai", "documentation"],
                        "content": text[:1500],
                    })
            except OSError:
                continue

    def _doc_text(self, doc: dict[str, Any]) -> str:
        return f"{doc['title']} {' '.join(doc['tags'])} {doc['mitre_id']} {doc['category']} {doc['content']}"

    def _build_indices(self):
        corpus = [self._doc_text(doc) for doc in self.documents]
        self._vectorizer = TfidfVectorizer(ngram_range=(1, 2), stop_words="english")
        tfidf_matrix = self._vectorizer.fit_transform(corpus)
        n_components = min(8, max(2, tfidf_matrix.shape[0] - 1), tfidf_matrix.shape[1])
        self._svd = TruncatedSVD(n_components=n_components, random_state=42)
        self._dense_matrix = self._svd.fit_transform(tfidf_matrix)

    def _bm25_scores(self, query: str) -> list[float]:
        query_tokens = _tokenize(query)
        n_docs = len(self.documents)
        doc_tokens_list = [_tokenize(self._doc_text(d)) for d in self.documents]
        df: Counter[str] = Counter()
        for tokens in doc_tokens_list:
            for t in set(tokens):
                df[t] += 1

        avg_len = sum(len(t) for t in doc_tokens_list) / max(n_docs, 1)
        k1, b = 1.4, 0.75
        q_upper = query.upper()

        scores = []
        for doc, doc_tokens in zip(self.documents, doc_tokens_list):
            tf = Counter(doc_tokens)
            doc_len = len(doc_tokens) or 1
            score = 0.0
            for q in query_tokens:
                if tf[q] == 0:
                    continue
                idf = math.log(1 + (n_docs - df[q] + 0.5) / (df[q] + 0.5))
                denom = tf[q] + k1 * (1 - b + b * (doc_len / avg_len))
                score += idf * ((tf[q] * (k1 + 1)) / denom)
            if doc["mitre_id"] in q_upper or any(tag.upper() in q_upper for tag in doc["tags"]):
                score += 2.5
            scores.append(score)
        return scores

    def _vector_scores(self, query: str) -> list[float]:
        q_tfidf = self._vectorizer.transform([query])
        q_dense = self._svd.transform(q_tfidf)
        sims = cosine_similarity(q_dense, self._dense_matrix)[0]
        return [float(max(0.0, s)) for s in sims]

    def search(self, query: str, top_k: int = 3) -> list[dict[str, Any]]:
        if not query.strip():
            return [
                {
                    **doc,
                    "bm25_score": 1.0,
                    "vector_score": 1.0,
                    "rrf_score": 1.0,
                    "relevance_score": 1.0,
                }
                for doc in self.documents[:top_k]
            ]

        bm25 = self._bm25_scores(query)
        vec = self._vector_scores(query)

        bm25_order = sorted(range(len(self.documents)), key=lambda i: bm25[i], reverse=True)
        vec_order = sorted(range(len(self.documents)), key=lambda i: vec[i], reverse=True)

        bm25_rank = {idx: rank + 1 for rank, idx in enumerate(bm25_order)}
        vec_rank = {idx: rank + 1 for rank, idx in enumerate(vec_order)}

        rrf_k = 12
        results = []
        for idx, doc in enumerate(self.documents):
            rrf = (1.0 / (rrf_k + bm25_rank[idx])) + (1.0 / (rrf_k + vec_rank[idx]))
            # Combine normalized signals for intuitive display relevance
            combined_rel = round(bm25[idx] + vec[idx] * 2.0 + rrf * 10.0, 3)
            results.append({
                **doc,
                "bm25_score": round(bm25[idx], 3),
                "vector_score": round(vec[idx], 3),
                "rrf_score": round(rrf, 4),
                "relevance_score": combined_rel,
            })

        results.sort(key=lambda x: (x["rrf_score"], x["relevance_score"]), reverse=True)
        return results[:top_k]


rag_store = HybridSecurityRAGStore()
