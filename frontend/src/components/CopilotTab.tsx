import React, { useEffect, useState } from "react";
import { BookOpen, Bot, Search, Send, Shield } from "lucide-react";
import { socApi } from "../api/client";
import type { CopilotResponse, DetectionRule, RagCitation } from "../types/soc";

interface Props {
  rules: DetectionRule[];
}

interface ChatItem {
  role: "user" | "assistant";
  text: string;
  meta?: CopilotResponse;
}

const SUGGESTED_PROMPTS = [
  "Summarize active threats and highest risk IPs",
  "What is the containment playbook for T1110 brute force?",
  "Analyze sudo privilege escalation and LOLBin indicators",
];

export const CopilotTab: React.FC<Props> = ({ rules }) => {
  const [question, setQuestion] = useState("");
  const [messages, setMessages] = useState<ChatItem[]>([
    {
      role: "assistant",
      text:
        "SentinelAI SOC Copilot ready. Ask me about live telemetry, active alerts, " +
        "suspicious IPs, Isolation Forest anomaly drivers, or MITRE ATT&CK containment runbooks.",
    },
  ]);
  const [asking, setAsking] = useState(false);

  const [ragQuery, setRagQuery] = useState("ransomware deleting backups");
  const [ragResults, setRagResults] = useState<RagCitation[]>([]);

  useEffect(() => {
    socApi
      .searchRag(ragQuery)
      .then((res) => setRagResults(res.results))
      .catch(() => setRagResults([]));
  }, []);

  const sendQuestion = async (q: string) => {
    const trimmed = q.trim();
    if (!trimmed || asking) return;
    setMessages((prev) => [...prev, { role: "user", text: trimmed }]);
    setQuestion("");
    setAsking(true);
    try {
      const res = await socApi.askCopilot(trimmed);
      setMessages((prev) => [
        ...prev,
        { role: "assistant", text: res.answer, meta: res },
      ]);
    } catch (err: unknown) {
      setMessages((prev) => [
        ...prev,
        { role: "assistant", text: `Error: ${(err as Error).message}` },
      ]);
    } finally {
      setAsking(false);
    }
  };

  const handleRagSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await socApi.searchRag(ragQuery);
      setRagResults(res.results);
    } catch {
      setRagResults([]);
    }
  };

  return (
    <>
      <div className="grid-equal">
        {/* AI SOC Copilot */}
        <div className="card" style={{ display: "flex", flexDirection: "column", height: 520 }}>
          <div className="card-header">
            <h3 className="card-title">
              <Bot size={16} color="#22d3ee" />
              AI SOC Analyst Copilot
            </h3>
            <span className="badge badge-cyan">Telemetry + Hybrid RAG</span>
          </div>

          <div
            style={{
              display: "flex",
              gap: 6,
              flexWrap: "wrap",
              marginBottom: 12,
            }}
          >
            {SUGGESTED_PROMPTS.map((p) => (
              <button
                key={p}
                className="btn btn-sm"
                style={{ fontSize: 11.5 }}
                onClick={() => sendQuestion(p)}
              >
                {p}
              </button>
            ))}
          </div>

          <div
            style={{
              flex: 1,
              overflowY: "auto",
              display: "flex",
              flexDirection: "column",
              gap: 10,
              padding: "8px 4px",
            }}
          >
            {messages.map((m, idx) => (
              <div
                key={idx}
                style={{
                  alignSelf: m.role === "user" ? "flex-end" : "flex-start",
                  maxWidth: "90%",
                  padding: "10px 13px",
                  borderRadius: 11,
                  background:
                    m.role === "user"
                      ? "rgba(34, 211, 238, 0.14)"
                      : "rgba(6, 9, 17, 0.85)",
                  border:
                    m.role === "user"
                      ? "1px solid var(--border-accent)"
                      : "1px solid var(--border-subtle)",
                  fontSize: 12.8,
                  lineHeight: 1.5,
                  whiteSpace: "pre-wrap",
                }}
              >
                <div>{m.text}</div>
                {m.meta && (
                  <div
                    className="mono"
                    style={{
                      marginTop: 8,
                      fontSize: 11,
                      color: "var(--text-muted)",
                    }}
                  >
                    Mode: {m.meta.engine_mode}
                    {m.meta.cited_event_ids.length > 0 &&
                      ` • Cited events: ${m.meta.cited_event_ids
                        .map((id) => `#${id}`)
                        .join(", ")}`}
                  </div>
                )}
              </div>
            ))}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              sendQuestion(question);
            }}
            style={{ display: "flex", gap: 8, marginTop: 12 }}
          >
            <input
              className="input"
              style={{ flex: 1 }}
              placeholder="Ask about an IP, alert, user, or MITRE playbook..."
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
            />
            <button type="submit" className="btn btn-primary" disabled={asking}>
              <Send size={14} />
              {asking ? "..." : "Ask"}
            </button>
          </form>
        </div>

        {/* Hybrid RAG Runbook Search */}
        <div className="card" style={{ display: "flex", flexDirection: "column", height: 520 }}>
          <div className="card-header">
            <h3 className="card-title">
              <BookOpen size={16} color="#a78bfa" />
              MITRE ATT&CK & Runbook RAG Explorer
            </h3>
            <span className="badge badge-violet">BM25 + Dense Vector + RRF</span>
          </div>

          <form onSubmit={handleRagSearch} style={{ display: "flex", gap: 8, marginBottom: 12 }}>
            <div style={{ position: "relative", flex: 1, display: "flex", alignItems: "center" }}>
              <Search size={14} color="#64748b" style={{ position: "absolute", left: 10 }} />
              <input
                className="input"
                style={{ width: "100%", paddingLeft: 30 }}
                value={ragQuery}
                onChange={(e) => setRagQuery(e.target.value)}
                placeholder="Search MITRE T1110, T1490, lateral movement, containment..."
              />
            </div>
            <button type="submit" className="btn">
              Search
            </button>
          </form>

          <div style={{ flex: 1, overflowY: "auto", display: "flex", flexDirection: "column", gap: 10 }}>
            {ragResults.map((doc) => (
              <div
                key={doc.id}
                style={{
                  padding: 12,
                  borderRadius: 10,
                  background: "rgba(6, 9, 17, 0.78)",
                  border: "1px solid var(--border-subtle)",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    marginBottom: 4,
                  }}
                >
                  <span style={{ fontWeight: 600, fontSize: 13 }}>{doc.title}</span>
                  <span className="badge badge-violet">{doc.mitre_id}</span>
                </div>
                <div className="mono" style={{ fontSize: 11, color: "var(--cyan)", marginBottom: 6 }}>
                  {doc.category} • RRF {doc.rrf_score ?? "-"} | BM25 {doc.bm25_score ?? "-"} | Vec {doc.vector_score ?? "-"}
                </div>
                <div style={{ fontSize: 12.5, color: "var(--text-secondary)", lineHeight: 1.45 }}>
                  {doc.content || doc.guidance}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Detection Rules Catalog */}
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">
            <Shield size={16} color="#10b981" />
            Active Detection Rules & MITRE Mapping ({rules.length})
          </h3>
        </div>
        <div className="table-wrap">
          <table className="soc-table">
            <thead>
              <tr>
                <th>Rule ID</th>
                <th>Name</th>
                <th>Severity</th>
                <th>MITRE Tactic</th>
                <th>MITRE Technique</th>
                <th>Threshold / Window</th>
                <th>Risk Score</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.rule_id}>
                  <td className="mono" style={{ color: "var(--cyan)" }}>
                    {r.rule_id}
                  </td>
                  <td style={{ fontWeight: 600 }}>{r.name}</td>
                  <td>
                    <span className={`badge badge-${r.severity.toLowerCase()}`}>
                      {r.severity}
                    </span>
                  </td>
                  <td>{r.mitre_tactic}</td>
                  <td className="mono" style={{ fontSize: 11.5 }}>
                    {r.mitre_technique}
                  </td>
                  <td className="mono">
                    {r.threshold} / {r.window_minutes}m
                  </td>
                  <td className="mono">{r.risk_score}/100</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
};
