import React from "react";
import { CheckCircle2, Cpu, FlaskConical, RefreshCw, ShieldCheck, XCircle } from "lucide-react";
import type { AIEvalsResponse } from "../types/soc";

interface Props {
  evals: AIEvalsResponse | null;
  onRefresh: () => void;
}

export const EvalsTab: React.FC<Props> = ({ evals, onRefresh }) => {
  const ml = evals?.ml_classifier;
  const rag = evals?.rag_retrieval;
  const grounding = evals?.agent_grounding;

  return (
    <>
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">
              <FlaskConical size={16} color="#22d3ee" />
              AI & ML Engineering Evaluation Benchmark
            </h3>
            <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 4 }}>
              Automated quality gates across Isolation Forest classification, Hybrid RAG retrieval, and zero-hallucination citation grounding
            </div>
          </div>
          <button className="btn btn-primary btn-sm" onClick={onRefresh}>
            <RefreshCw size={13} />
            Run Evals
          </button>
        </div>

        {!evals ? (
          <div style={{ color: "var(--text-muted)", fontSize: 13 }}>
            Loading benchmark results...
          </div>
        ) : (
          <div className="kpi-grid" style={{ gridTemplateColumns: "repeat(4, minmax(0, 1fr))" }}>
            <div className="kpi-card">
              <div className="kpi-label">
                <span>ML F1-Score</span>
                <Cpu size={14} color="#a78bfa" />
              </div>
              <div className="kpi-value" style={{ color: "#ddd6fe" }}>
                {(ml!.f1_score * 100).toFixed(1)}%
              </div>
              <div className="kpi-meta">
                ROC-AUC: {(ml!.roc_auc * 100).toFixed(1)}% ({ml!.test_samples} test entities)
              </div>
            </div>

            <div className="kpi-card">
              <div className="kpi-label">
                <span>ML Precision / Recall</span>
                <Cpu size={14} color="#22d3ee" />
              </div>
              <div className="kpi-value" style={{ fontSize: 21 }}>
                {(ml!.precision * 100).toFixed(0)}% / {(ml!.recall * 100).toFixed(0)}%
              </div>
              <div className="kpi-meta">{ml!.model_name}</div>
            </div>

            <div className="kpi-card">
              <div className="kpi-label">
                <span>Hybrid RAG Recall@3</span>
                <FlaskConical size={14} color="#10b981" />
              </div>
              <div className="kpi-value" style={{ color: "#6ee7b7" }}>
                {(rag!.recall_at_3 * 100).toFixed(1)}%
              </div>
              <div className="kpi-meta">
                MRR: {rag!.mrr.toFixed(3)} • Top-1: {(rag!.top_1_accuracy * 100).toFixed(0)}%
              </div>
            </div>

            <div className="kpi-card">
              <div className="kpi-label">
                <span>Citation Precision</span>
                <ShieldCheck size={14} color="#22d3ee" />
              </div>
              <div className="kpi-value" style={{ color: "#6ee7b7" }}>
                {(grounding!.citation_precision * 100).toFixed(0)}%
              </div>
              <div className="kpi-meta">
                {grounding!.hallucinated_citations} hallucinations • HITL {(grounding!.hitl_compliance_rate * 100).toFixed(0)}%
              </div>
            </div>
          </div>
        )}
      </div>

      {evals && (
        <div className="grid-equal">
          {/* ML Confusion Matrix & Features */}
          <div className="card">
            <div className="card-header">
              <h3 className="card-title">
                <Cpu size={16} color="#a78bfa" />
                Isolation Forest Held-Out Confusion Matrix
              </h3>
              <span className="badge badge-violet">{ml!.features_count} features</span>
            </div>

            <div
              style={{
                display: "grid",
                gridTemplateColumns: "1fr 1fr",
                gap: 10,
                marginBottom: 16,
              }}
            >
              <div className="kpi-card">
                <div className="kpi-label">True Positives (TP)</div>
                <div className="kpi-value" style={{ color: "#6ee7b7" }}>
                  {ml!.confusion_matrix.tp}
                </div>
                <div className="kpi-meta">Attacks correctly flagged</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">False Positives (FP)</div>
                <div className="kpi-value" style={{ color: "#fcd34d" }}>
                  {ml!.confusion_matrix.fp}
                </div>
                <div className="kpi-meta">Benign entities flagged</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">True Negatives (TN)</div>
                <div className="kpi-value" style={{ color: "#22d3ee" }}>
                  {ml!.confusion_matrix.tn}
                </div>
                <div className="kpi-meta">Benign baseline passed</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">False Negatives (FN)</div>
                <div className="kpi-value" style={{ color: "#fca5a5" }}>
                  {ml!.confusion_matrix.fn}
                </div>
                <div className="kpi-meta">Missed anomalies</div>
              </div>
            </div>

            <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              <strong>Engineered Feature Vector:</strong>{" "}
              <span className="mono">{ml!.feature_names.join(", ")}</span>
            </div>
          </div>

          {/* RAG Retrieval Benchmark */}
          <div className="card">
            <div className="card-header">
              <h3 className="card-title">
                <FlaskConical size={16} color="#10b981" />
                Hybrid RAG Retrieval Benchmark ({rag!.benchmark_queries} queries)
              </h3>
              <span className="badge badge-cyan">BM25 + SVD Vector + RRF</span>
            </div>

            <div className="table-wrap">
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Benchmark Query</th>
                    <th>Expected Doc</th>
                    <th>Rank</th>
                    <th>Pass</th>
                  </tr>
                </thead>
                <tbody>
                  {rag!.cases.map((c) => (
                    <tr key={c.expected_id}>
                      <td style={{ fontSize: 12 }}>{c.query}</td>
                      <td className="mono" style={{ color: "var(--violet)", fontSize: 11.5 }}>
                        {c.expected_id}
                      </td>
                      <td className="mono">{c.rank ? `#${c.rank}` : "-"}</td>
                      <td>
                        {c.passed ? (
                          <CheckCircle2 size={15} color="#10b981" />
                        ) : (
                          <XCircle size={15} color="#ef4444" />
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </>
  );
};
