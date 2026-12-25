import React, { useEffect, useState } from "react";
import {
  BookOpen,
  Bot,
  CheckCircle2,
  FileSearch,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { socApi } from "../api/client";
import type { AlertItem, InvestigationReport } from "../types/soc";

interface Props {
  alerts: AlertItem[];
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}

export const AlertsTab: React.FC<Props> = ({ alerts, onRefresh, onNotify }) => {
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [statusFilter, setStatusFilter] = useState<string>("ALL");
  const [selectedId, setSelectedId] = useState<number | null>(
    alerts[0]?.id ?? null
  );
  const [investigation, setInvestigation] =
    useState<InvestigationReport | null>(null);
  const [loadingInv, setLoadingInv] = useState(false);
  const [notes, setNotes] = useState("");

  const filtered = alerts.filter((a) => {
    if (severityFilter !== "ALL" && a.severity !== severityFilter) return false;
    if (statusFilter !== "ALL" && a.status !== statusFilter) return false;
    return true;
  });

  const selectedAlert =
    filtered.find((a) => a.id === selectedId) || filtered[0] || null;

  useEffect(() => {
    if (!selectedAlert) {
      setInvestigation(null);
      return;
    }
    setNotes(selectedAlert.analyst_notes || "");
    socApi
      .getInvestigation(selectedAlert.id)
      .then((res) => setInvestigation(res.investigation))
      .catch(() => setInvestigation(null));
  }, [selectedAlert?.id]);

  const handleInvestigate = async () => {
    if (!selectedAlert) return;
    setLoadingInv(true);
    try {
      const res = await socApi.investigateAlert(selectedAlert.id);
      setInvestigation(res.investigation);
      onNotify(`AI Investigation completed for Alert #${selectedAlert.id}`);
      onRefresh();
    } catch (err: unknown) {
      onNotify(`Investigation failed: ${(err as Error).message}`);
    } finally {
      setLoadingInv(false);
    }
  };

  const handleDecision = async (decision: "approved" | "dismissed") => {
    if (!selectedAlert) return;
    try {
      const res = await socApi.decideInvestigation(selectedAlert.id, decision);
      setInvestigation(res.investigation);
      onNotify(
        decision === "approved"
          ? `Containment approved & Alert #${selectedAlert.id} resolved`
          : `Alert #${selectedAlert.id} marked false positive`
      );
      onRefresh();
    } catch (err: unknown) {
      onNotify(`Decision update failed: ${(err as Error).message}`);
    }
  };

  const handleSaveCase = async (newStatus?: string) => {
    if (!selectedAlert) return;
    try {
      await socApi.updateAlert(selectedAlert.id, {
        status: newStatus || selectedAlert.status,
        analyst_notes: notes,
      });
      onNotify(`Updated case notes for Alert #${selectedAlert.id}`);
      onRefresh();
    } catch (err: unknown) {
      onNotify(`Failed to update alert: ${(err as Error).message}`);
    }
  };

  return (
    <div className="split-alerts">
      {/* Left: Alert Queue */}
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">
            <ShieldAlert size={16} color="#ef4444" />
            Detection Alert Queue ({filtered.length})
          </h3>
          <div style={{ display: "flex", gap: 8 }}>
            <select
              className="select"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
            </select>
            <select
              className="select"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="ALL">All Status</option>
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False Positive</option>
            </select>
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {filtered.length === 0 ? (
            <div style={{ color: "var(--text-muted)", fontSize: 13, padding: 16 }}>
              No alerts match the current filter.
            </div>
          ) : (
            filtered.map((alert) => (
              <div
                key={alert.id}
                className={`alert-row ${
                  selectedAlert?.id === alert.id ? "selected" : ""
                }`}
                onClick={() => setSelectedId(alert.id)}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 8,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span
                      className={`badge badge-${alert.severity.toLowerCase()}`}
                    >
                      {alert.severity}
                    </span>
                    <span className="mono" style={{ fontSize: 12, color: "var(--cyan)" }}>
                      {alert.rule_id}
                    </span>
                    <span style={{ fontWeight: 600, fontSize: 13 }}>
                      {alert.rule_name}
                    </span>
                  </div>
                  <span className="badge badge-cyan">{alert.status}</span>
                </div>

                <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                  {alert.explanation}
                </div>

                <div
                  className="mono"
                  style={{
                    display: "flex",
                    gap: 14,
                    flexWrap: "wrap",
                    fontSize: 11,
                    color: "var(--text-muted)",
                  }}
                >
                  {alert.source_ip && <span>IP: {alert.source_ip}</span>}
                  {alert.username && <span>USER: {alert.username}</span>}
                  {alert.host && <span>HOST: {alert.host}</span>}
                  {alert.mitre_technique && (
                    <span style={{ color: "var(--violet)" }}>
                      {alert.mitre_technique.split(" - ")[0]}
                    </span>
                  )}
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Right: AI SOC Investigator & Case Workbench */}
      <div className="card">
        {!selectedAlert ? (
          <div style={{ color: "var(--text-muted)", fontSize: 13, padding: 24 }}>
            Select an alert on the left to inspect evidence and launch the AI Investigation Agent.
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "flex-start",
                gap: 12,
                paddingBottom: 14,
                borderBottom: "1px solid var(--border-subtle)",
              }}
            >
              <div>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span
                    className={`badge badge-${selectedAlert.severity.toLowerCase()}`}
                  >
                    {selectedAlert.severity}
                  </span>
                  <span className="mono" style={{ fontSize: 12, color: "var(--cyan)" }}>
                    Alert #{selectedAlert.id} • {selectedAlert.rule_id}
                  </span>
                </div>
                <h3 style={{ margin: "8px 0 4px", fontSize: 17 }}>
                  {selectedAlert.rule_name}
                </h3>
                <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                  {selectedAlert.mitre_tactic} • {selectedAlert.mitre_technique}
                </div>
              </div>

              <button
                className="btn btn-primary"
                onClick={handleInvestigate}
                disabled={loadingInv}
              >
                <Bot size={15} />
                {loadingInv
                  ? "Investigating..."
                  : investigation
                  ? "Re-Run AI Agent"
                  : "Run AI Investigation"}
              </button>
            </div>

            {!investigation ? (
              <div
                style={{
                  padding: 18,
                  borderRadius: 11,
                  border: "1px dashed var(--border-accent)",
                  background: "rgba(34, 211, 238, 0.04)",
                  fontSize: 13,
                  color: "var(--text-secondary)",
                }}
              >
                Click <strong>Run AI Investigation</strong> to correlate timeline events,
                score entity anomalies, retrieve MITRE ATT&CK / SOC runbooks via RAG, and
                generate an evidence-cited containment plan.
              </div>
            ) : (
              <>
                {/* Verdict & Risk Banner */}
                <div
                  style={{
                    padding: 14,
                    borderRadius: 11,
                    background: "rgba(6, 9, 17, 0.85)",
                    border: "1px solid var(--border-accent)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 8,
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      flexWrap: "wrap",
                      gap: 8,
                    }}
                  >
                    <span className="badge badge-critical">
                      {investigation.verdict}
                    </span>
                    <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                      <span className="badge badge-violet">
                        {investigation.engine_mode}
                      </span>
                      <span className="mono" style={{ fontWeight: 700, color: "#fca5a5" }}>
                        Risk {investigation.risk_score}/100
                      </span>
                    </div>
                  </div>
                  <p style={{ margin: 0, fontSize: 13, lineHeight: 1.55 }}>
                    {investigation.executive_summary}
                  </p>
                  <div className="mono" style={{ fontSize: 11.5, color: "var(--cyan)" }}>
                    Cited Event IDs:{" "}
                    {investigation.cited_event_ids.map((id) => `#${id}`).join(", ")}
                  </div>
                </div>

                {/* Attack Chain Timeline */}
                <div>
                  <h4
                    style={{
                      margin: "0 0 10px",
                      fontSize: 13,
                      display: "flex",
                      alignItems: "center",
                      gap: 6,
                    }}
                  >
                    <FileSearch size={14} color="#22d3ee" />
                    Reconstructed Attack Chain ({investigation.attack_chain.length} events)
                  </h4>
                  <div style={{ maxHeight: 210, overflowY: "auto", paddingLeft: 6 }}>
                    {investigation.attack_chain.map((step) => (
                      <div
                        key={step.event_id}
                        className={`chain-item ${step.is_primary_evidence ? "primary" : ""}`}
                      >
                        <div
                          className="mono"
                          style={{
                            fontSize: 11,
                            color: step.is_primary_evidence
                              ? "#fca5a5"
                              : "var(--text-muted)",
                          }}
                        >
                          #{step.event_id} • {step.timestamp} • {step.event_type}
                        </div>
                        <div style={{ fontSize: 12.5, marginTop: 2 }}>
                          {step.summary}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* RAG Runbooks */}
                <div>
                  <h4
                    style={{
                      margin: "0 0 8px",
                      fontSize: 13,
                      display: "flex",
                      alignItems: "center",
                      gap: 6,
                    }}
                  >
                    <BookOpen size={14} color="#a78bfa" />
                    RAG MITRE & Runbook Citations
                  </h4>
                  <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                    {investigation.rag_citations.map((cit) => (
                      <div
                        key={cit.id}
                        style={{
                          padding: "10px 12px",
                          borderRadius: 9,
                          background: "rgba(6, 9, 17, 0.7)",
                          border: "1px solid var(--border-subtle)",
                          fontSize: 12,
                        }}
                      >
                        <div
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            marginBottom: 4,
                            fontWeight: 600,
                          }}
                        >
                          <span>{cit.title}</span>
                          <span className="mono" style={{ color: "var(--violet)" }}>
                            score {cit.relevance_score}
                          </span>
                        </div>
                        <div style={{ color: "var(--text-secondary)", lineHeight: 1.45 }}>
                          {cit.guidance}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Human-in-the-Loop Containment */}
                <div
                  style={{
                    padding: 13,
                    borderRadius: 10,
                    background: "rgba(16, 185, 129, 0.05)",
                    border: "1px solid rgba(16, 185, 129, 0.25)",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      marginBottom: 10,
                    }}
                  >
                    <h4
                      style={{
                        margin: 0,
                        fontSize: 13,
                        display: "flex",
                        alignItems: "center",
                        gap: 6,
                      }}
                    >
                      <ShieldCheck size={15} color="#10b981" />
                      Advisory Containment Plan (Human Approval Required)
                    </h4>
                    <span className="badge badge-cyan">
                      {investigation.approval_status}
                    </span>
                  </div>

                  {investigation.containment_actions.map((act) => (
                    <div
                      key={act.action_id}
                      style={{
                        padding: "8px 10px",
                        borderRadius: 8,
                        background: "rgba(6, 9, 17, 0.75)",
                        marginBottom: 8,
                      }}
                    >
                      <div style={{ fontSize: 12.5, fontWeight: 600 }}>
                        {act.title}
                      </div>
                      <div
                        className="mono"
                        style={{
                          fontSize: 11.5,
                          color: "var(--cyan)",
                          marginTop: 4,
                        }}
                      >
                        $ {act.command_preview}
                      </div>
                      <div style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 2 }}>
                        Impact: {act.risk_impact}
                      </div>
                    </div>
                  ))}

                  <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
                    <button
                      className="btn btn-success btn-sm"
                      onClick={() => handleDecision("approved")}
                    >
                      <CheckCircle2 size={13} />
                      Approve Containment & Resolve
                    </button>
                    <button
                      className="btn btn-danger btn-sm"
                      onClick={() => handleDecision("dismissed")}
                    >
                      <XCircle size={13} />
                      Dismiss / False Positive
                    </button>
                  </div>
                </div>
              </>
            )}

            {/* Case Notes */}
            <div
              style={{
                borderTop: "1px solid var(--border-subtle)",
                paddingTop: 12,
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <label style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                SOC Analyst Case Notes
              </label>
              <textarea
                className="textarea"
                rows={2}
                placeholder="Record triage findings, ticket ID, or escalation notes..."
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
              />
              <div style={{ display: "flex", gap: 8 }}>
                <button
                  className="btn btn-sm"
                  onClick={() => handleSaveCase("investigating")}
                >
                  Mark Investigating
                </button>
                <button className="btn btn-sm" onClick={() => handleSaveCase()}>
                  Save Notes
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
