from datetime import datetime, timezone
from typing import Any

from app.ai.ml_model import ml_anomaly_model
from app.ai.rag_knowledge import rag_store
from app.database.database import get_events_by_ids, list_investigations


RAG_BENCHMARK_CASES = [
    {
        "query": "ssh brute force repeated failed password attempts",
        "expected_id": "RB-T1110-001",
    },
    {
        "query": "attacker trying many different usernames from one IP",
        "expected_id": "RB-T1110-003",
    },
    {
        "query": "successful login right after multiple failed logins",
        "expected_id": "RB-T1078",
    },
    {
        "query": "reading /etc/shadow with elevated sudo privileges",
        "expected_id": "RB-T1548-003",
    },
    {
        "query": "encoded powershell staging and certutil download",
        "expected_id": "RB-T1059",
    },
    {
        "query": "ransomware deleting volume shadow copies and backups",
        "expected_id": "RB-T1490",
    },
    {
        "query": "pivoting from bastion server to internal hosts",
        "expected_id": "RB-T1021-004",
    },
    {
        "query": "can AI automatically isolate host without human approval",
        "expected_id": "RB-SOC-HITL",
    },
]


def evaluate_rag_retrieval(top_k: int = 3) -> dict[str, Any]:
    hits_at_1 = 0
    hits_at_k = 0
    reciprocal_ranks = []
    case_details = []

    for case in RAG_BENCHMARK_CASES:
        results = rag_store.search(case["query"], top_k=top_k)
        result_ids = [r["id"] for r in results]
        expected = case["expected_id"]

        rank = result_ids.index(expected) + 1 if expected in result_ids else 0
        if rank == 1:
            hits_at_1 += 1
        if rank > 0:
            hits_at_k += 1
            reciprocal_ranks.append(1.0 / rank)
        else:
            reciprocal_ranks.append(0.0)

        case_details.append({
            "query": case["query"],
            "expected_id": expected,
            "top_result_id": result_ids[0] if result_ids else None,
            "rank": rank or None,
            "passed": rank > 0,
        })

    n = len(RAG_BENCHMARK_CASES)
    return {
        "retriever_type": "Hybrid(BM25 + TFIDF-TruncatedSVD-Cosine + RRF)",
        "corpus_size": len(rag_store.documents),
        "benchmark_queries": n,
        "top_1_accuracy": round(hits_at_1 / n, 4),
        f"recall_at_{top_k}": round(hits_at_k / n, 4),
        "mrr": round(sum(reciprocal_ranks) / n, 4),
        "cases": case_details,
    }


def evaluate_investigator_grounding() -> dict[str, Any]:
    investigations = list_investigations(limit=50)
    if not investigations:
        return {
            "investigations_audited": 0,
            "citation_precision": 1.0,
            "hallucinated_citations": 0,
            "hitl_compliance_rate": 1.0,
            "status": "no_stored_investigations_yet",
        }

    total_citations = 0
    valid_citations = 0
    hitl_compliant = 0

    for inv in investigations:
        cited_ids = inv.get("cited_event_ids") or []
        existing = {e["id"] for e in get_events_by_ids(cited_ids)}
        total_citations += len(cited_ids)
        valid_citations += sum(1 for cid in cited_ids if cid in existing)

        actions = inv.get("containment_actions") or []
        if actions and all(a.get("requires_human_approval") is True for a in actions):
            hitl_compliant += 1

    precision = round(valid_citations / total_citations, 4) if total_citations else 1.0
    return {
        "investigations_audited": len(investigations),
        "total_citations_checked": total_citations,
        "citation_precision": precision,
        "hallucinated_citations": total_citations - valid_citations,
        "hitl_compliance_rate": round(hitl_compliant / len(investigations), 4),
        "status": "verified",
    }


def run_ai_evals() -> dict[str, Any]:
    return {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "ml_classifier": ml_anomaly_model.evaluate(),
        "rag_retrieval": evaluate_rag_retrieval(top_k=3),
        "agent_grounding": evaluate_investigator_grounding(),
    }
