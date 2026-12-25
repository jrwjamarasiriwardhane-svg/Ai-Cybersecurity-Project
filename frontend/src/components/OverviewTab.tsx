import React from "react";
import {
  Activity,
  AlertTriangle,
  BrainCircuit,
  Cpu,
  Play,
  Radar,
  ShieldAlert,
  Terminal,
  Zap,
} from "lucide-react";
import type { DashboardSummary, SimulationScenario } from "../types/soc";

interface Props {
  summary: DashboardSummary | null;
  scenarios: SimulationScenario[];
  busyAction: string | null;
  onRunScenario: (scenarioId: string) => void;
  onRunDetection: () => void;
  onNavigate: (tab: "alerts" | "anomalies" | "events" | "copilot") => void;
}

export const OverviewTab: React.FC<Props> = ({
  summary,
  scenarios,
  busyAction,
  onRunScenario,
  onRunDetection,
  onNavigate,
}) => {
  const kpis = summary?.kpis;
  const timeline = summary?.timeline || [];
  const maxEvents = Math.max(
    1,
    ...timeline.map((t) => t.normal + t.suspicious)
  );

  return (
    <>
      {/* KPI Cards */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">
            <span>Ingested Telemetry</span>
            <Activity size={15} color="#22d3ee" />
          </div>
          <div className="kpi-value">{kpis?.total_events ?? 0}</div>
          <div className="kpi-meta">Normalized SOC events stored</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Open Case Queue</span>
            <AlertTriangle size={15} color="#f59e0b" />
          </div>
          <div className="kpi-value" style={{ color: "#fcd34d" }}>
            {kpis?.open_alerts ?? 0}
          </div>
          <div className="kpi-meta">
            {kpis?.total_alerts ?? 0} total alerts generated
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Critical & High</span>
            <ShieldAlert size={15} color="#ef4444" />
          </div>
          <div className="kpi-value" style={{ color: "#fca5a5" }}>
            {kpis?.critical_high_alerts ?? 0}
          </div>
          <div className="kpi-meta">Requires rapid Tier-2/3 triage</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Peak ML Anomaly</span>
            <Radar size={15} color="#a78bfa" />
          </div>
          <div className="kpi-value" style={{ color: "#ddd6fe" }}>
            {kpis?.peak_anomaly_score ?? 0}
            <span style={{ fontSize: 13, color: "#94a3b8" }}>/100</span>
          </div>
          <div className="kpi-meta">Behavioral Z-score & entropy</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>AI Investigations</span>
            <BrainCircuit size={15} color="#10b981" />
          </div>
          <div className="kpi-value" style={{ color: "#6ee7b7" }}>
            {kpis?.investigations_completed ?? 0}
          </div>
          <div className="kpi-meta">{kpis?.ai_mode || "Local Engine"}</div>
        </div>
      </div>

      {/* Attack Scenario Simulator Bar */}
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">
            <Zap size={16} color="#22d3ee" />
            Red-Team Telemetry Simulator & Detection Trigger
          </h3>
          <button
            className="btn btn-primary btn-sm"
            onClick={onRunDetection}
            disabled={busyAction !== null}
          >
            <Play size={13} />
            {busyAction === "detect" ? "Analyzing..." : "Run Detection Engine"}
          </button>
        </div>

        <div className="grid-equal">
          {scenarios.map((sc) => (
            <div
              key={sc.id}
              style={{
                padding: "12px 14px",
                borderRadius: 10,
                border: "1px solid var(--border-subtle)",
                background: "rgba(6, 9, 17, 0.7)",
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                gap: 12,
              }}
            >
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>{sc.name}</div>
                <div
                  style={{
                    fontSize: 12,
                    color: "var(--text-secondary)",
                    marginTop: 4,
                  }}
                >
                  {sc.description}
                </div>
                {sc.mitre.length > 0 && (
                  <div
                    style={{
                      display: "flex",
                      gap: 6,
                      marginTop: 7,
                      flexWrap: "wrap",
                    }}
                  >
                    {sc.mitre.map((m) => (
                      <span key={m} className="badge badge-violet">
                        {m}
                      </span>
                    ))}
                  </div>
                )}
              </div>
              <button
                className="btn btn-sm"
                onClick={() => onRunScenario(sc.id)}
                disabled={busyAction !== null}
                style={{ whiteSpace: "nowrap" }}
              >
                <Terminal size={13} />
                {busyAction === sc.id ? "Injecting..." : "Simulate"}
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* Telemetry Timeline + MITRE Tactics */}
      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">
              <Activity size={16} color="#22d3ee" />
              Event Telemetry Burst Timeline (Normal vs Suspicious)
            </h3>
            <button
              className="btn btn-sm"
              onClick={() => onNavigate("events")}
            >
              Inspect Logs
            </button>
          </div>

          {timeline.length === 0 ? (
            <div style={{ color: "var(--text-muted)", fontSize: 13, padding: "24px 0" }}>
              No telemetry ingested yet. Trigger a simulated attack scenario above or post logs to{" "}
              <code className="mono">/api/v1/events</code>.
            </div>
          ) : (
            <div
              style={{
                display: "flex",
                alignItems: "flex-end",
                gap: 8,
                height: 185,
                paddingTop: 18,
              }}
            >
              {timeline.map((bucket) => {
                const total = bucket.normal + bucket.suspicious;
                const totalPct = Math.max(8, Math.round((total / maxEvents) * 100));
                const suspPct = total > 0 ? Math.round((bucket.suspicious / total) * 100) : 0;
                return (
                  <div
                    key={bucket.time}
                    title={`${bucket.time} — Normal: ${bucket.normal}, Suspicious: ${bucket.suspicious}`}
                    style={{
                      flex: 1,
                      display: "flex",
                      flexDirection: "column",
                      alignItems: "center",
                      gap: 6,
                      height: "100%",
                      justifyContent: "flex-end",
                    }}
                  >
                    <span
                      className="mono"
                      style={{ fontSize: 10, color: "var(--text-muted)" }}
                    >
                      {total}
                    </span>
                    <div
                      style={{
                        width: "100%",
                        maxWidth: 34,
                        height: `${totalPct}%`,
                        borderRadius: "6px 6px 2px 2px",
                        overflow: "hidden",
                        display: "flex",
                        flexDirection: "column",
                        background: "rgba(34, 211, 238, 0.25)",
                        border: "1px solid rgba(34, 211, 238, 0.35)",
                      }}
                    >
                      <div
                        style={{
                          height: `${suspPct}%`,
                          background: "rgba(239, 68, 68, 0.85)",
                        }}
                      />
                    </div>
                    <span
                      className="mono"
                      style={{
                        fontSize: 9.5,
                        color: "var(--text-muted)",
                        transform: "rotate(-20deg)",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {bucket.time.slice(11)}
                    </span>
                  </div>
                );
              })}
            </div>
          )}

          <div
            style={{
              display: "flex",
              gap: 16,
              marginTop: 18,
              fontSize: 11.5,
              color: "var(--text-secondary)",
            }}
          >
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <span
                style={{
                  width: 10,
                  height: 10,
                  borderRadius: 2,
                  background: "rgba(239, 68, 68, 0.85)",
                }}
              />
              Suspicious / Failed / Privileged
            </span>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <span
                style={{
                  width: 10,
                  height: 10,
                  borderRadius: 2,
                  background: "rgba(34, 211, 238, 0.45)",
                }}
              />
              Baseline / Routine
            </span>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">
              <Cpu size={16} color="#a78bfa" />
              MITRE ATT&CK Tactics & Top Entities
            </h3>
            <button
              className="btn btn-sm"
              onClick={() => onNavigate("alerts")}
            >
              Triage Queue
            </button>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {(summary?.mitre_tactics || []).length === 0 ? (
              <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
                No MITRE tactics triggered yet.
              </div>
            ) : (
              summary?.mitre_tactics.map((item) => (
                <div key={item.tactic}>
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      fontSize: 12.5,
                      marginBottom: 4,
                    }}
                  >
                    <span>{item.tactic}</span>
                    <span className="mono" style={{ color: "var(--cyan)" }}>
                      {item.count}
                    </span>
                  </div>
                  <div className="bar-track">
                    <div
                      className="bar-fill"
                      style={{
                        width: `${Math.min(100, item.count * 22)}%`,
                        background: "linear-gradient(90deg, #a78bfa, #22d3ee)",
                      }}
                    />
                  </div>
                </div>
              ))
            )}
          </div>

          <div
            style={{
              marginTop: 18,
              paddingTop: 14,
              borderTop: "1px solid var(--border-subtle)",
              display: "grid",
              gridTemplateColumns: "1fr 1fr",
              gap: 12,
            }}
          >
            <div>
              <div
                style={{
                  fontSize: 11,
                  color: "var(--text-muted)",
                  textTransform: "uppercase",
                  marginBottom: 8,
                }}
              >
                Top Source IPs
              </div>
              {(summary?.top_source_ips || []).slice(0, 4).map((ip) => (
                <div
                  key={ip.ip}
                  className="mono"
                  style={{
                    fontSize: 12,
                    display: "flex",
                    justifyContent: "space-between",
                    padding: "3px 0",
                  }}
                >
                  <span>{ip.ip}</span>
                  <span style={{ color: "var(--amber)" }}>{ip.events}</span>
                </div>
              ))}
            </div>
            <div>
              <div
                style={{
                  fontSize: 11,
                  color: "var(--text-muted)",
                  textTransform: "uppercase",
                  marginBottom: 8,
                }}
              >
                Targeted Accounts
              </div>
              {(summary?.top_targeted_users || []).slice(0, 4).map((u) => (
                <div
                  key={u.username}
                  className="mono"
                  style={{
                    fontSize: 12,
                    display: "flex",
                    justifyContent: "space-between",
                    padding: "3px 0",
                  }}
                >
                  <span>{u.username}</span>
                  <span style={{ color: "var(--cyan)" }}>{u.events}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Top ML Anomalies Preview */}
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">
            <Radar size={16} color="#10b981" />
            High-Risk Entities Flagged by Behavioral ML
          </h3>
          <button
            className="btn btn-sm"
            onClick={() => onNavigate("anomalies")}
          >
            Open ML Radar
          </button>
        </div>

        {(summary?.top_anomalies || []).length === 0 ? (
          <div style={{ fontSize: 13, color: "var(--text-muted)" }}>
            Run a simulation or ingest telemetry to generate behavioral ML profiles.
          </div>
        ) : (
          <div className="grid-3">
            {summary?.top_anomalies.slice(0, 3).map((anom) => (
              <div
                key={`${anom.entity_type}-${anom.entity}`}
                style={{
                  padding: 13,
                  borderRadius: 10,
                  border: "1px solid var(--border-subtle)",
                  background: "rgba(6, 9, 17, 0.7)",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    marginBottom: 8,
                  }}
                >
                  <span className="mono" style={{ fontWeight: 600, fontSize: 13 }}>
                    {anom.entity}
                  </span>
                  <span
                    className={`badge badge-${anom.risk_level.toLowerCase()}`}
                  >
                    {anom.anomaly_score}/100
                  </span>
                </div>
                <div style={{ fontSize: 11.5, color: "var(--text-muted)", marginBottom: 6 }}>
                  {anom.entity_type.toUpperCase()} • {anom.event_count} events
                </div>
                <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                  {anom.contributing_factors[0]}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </>
  );
};
