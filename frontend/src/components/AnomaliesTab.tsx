import React from "react";
import { Activity, Cpu, Radar } from "lucide-react";
import type { AnomalyResponse } from "../types/soc";

interface Props {
  data: AnomalyResponse | null;
}

export const AnomaliesTab: React.FC<Props> = ({ data }) => {
  const anomalies = data?.anomalies || [];
  const stats = data?.baseline_stats;

  return (
    <>
      <div className="kpi-grid" style={{ gridTemplateColumns: "repeat(4, minmax(0, 1fr))" }}>
        <div className="kpi-card">
          <div className="kpi-label">
            <span>Events Profiled</span>
            <Activity size={14} color="#22d3ee" />
          </div>
          <div className="kpi-value">{data?.total_events_profiled ?? 0}</div>
          <div className="kpi-meta">Behavioral sliding window</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">
            <span>Tracked Source IPs</span>
            <Radar size={14} color="#a78bfa" />
          </div>
          <div className="kpi-value">{stats?.unique_ips ?? 0}</div>
          <div className="kpi-meta">Distinct network origins</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">
            <span>Monitored Hosts</span>
            <Cpu size={14} color="#10b981" />
          </div>
          <div className="kpi-value">{stats?.unique_hosts ?? 0}</div>
          <div className="kpi-meta">{stats?.unique_users ?? 0} observed accounts</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">
            <span>Global Auth Failure Rate</span>
            <Activity size={14} color="#f59e0b" />
          </div>
          <div className="kpi-value">
            {Math.round((stats?.global_failure_rate ?? 0) * 100)}%
          </div>
          <div className="kpi-meta">Population baseline reference</div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">
            <Radar size={16} color="#a78bfa" />
            Explainable Behavioral ML Anomaly Radar
          </h3>
          <span className="badge badge-violet">
            {data?.model_architecture || "IsolationForest + Z-Score/Entropy"}
          </span>
        </div>

        {anomalies.length === 0 ? (
          <div style={{ color: "var(--text-muted)", fontSize: 13 }}>
            No entity telemetry available to score yet.
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {anomalies.map((item) => {
              const barColor =
                item.anomaly_score >= 80
                  ? "#ef4444"
                  : item.anomaly_score >= 60
                  ? "#f97316"
                  : item.anomaly_score >= 35
                  ? "#f59e0b"
                  : "#10b981";
              return (
                <div
                  key={`${item.entity_type}-${item.entity}`}
                  style={{
                    padding: 15,
                    borderRadius: 11,
                    border: "1px solid var(--border-subtle)",
                    background: "rgba(6, 9, 17, 0.72)",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      flexWrap: "wrap",
                      gap: 10,
                      marginBottom: 10,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                      <span className="badge badge-cyan">{item.entity_type}</span>
                      <span className="mono" style={{ fontWeight: 700, fontSize: 14 }}>
                        {item.entity}
                      </span>
                      <span
                        className={`badge badge-${item.risk_level.toLowerCase()}`}
                      >
                        {item.risk_level} ({item.anomaly_score}/100)
                      </span>
                      {item.iforest_score !== undefined && (
                        <span className="badge badge-violet">
                          IForest {item.iforest_score} | Stat {item.statistical_score}
                        </span>
                      )}
                    </div>
                    <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                      Events: {item.event_count} • Velocity: {item.burst_velocity}/min •
                      Entropy: {item.avg_entropy} bits
                    </div>
                  </div>

                  <div className="bar-track" style={{ marginBottom: 12 }}>
                    <div
                      className="bar-fill"
                      style={{ width: `${item.anomaly_score}%`, background: barColor }}
                    />
                  </div>

                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "1.4fr 1fr",
                      gap: 14,
                    }}
                  >
                    <div>
                      <div
                        style={{
                          fontSize: 11,
                          color: "var(--text-muted)",
                          textTransform: "uppercase",
                          marginBottom: 6,
                        }}
                      >
                        Explainable Feature Drivers
                      </div>
                      <ul
                        style={{
                          margin: 0,
                          paddingLeft: 18,
                          fontSize: 12.5,
                          color: "var(--text-secondary)",
                        }}
                      >
                        {item.contributing_factors.map((f) => (
                          <li key={f}>{f}</li>
                        ))}
                      </ul>
                    </div>

                    <div
                      className="mono"
                      style={{
                        display: "grid",
                        gridTemplateColumns: "1fr 1fr",
                        gap: 6,
                        fontSize: 11.5,
                        color: "var(--text-secondary)",
                      }}
                    >
                      <div>z(velocity): {item.z_scores.velocity}</div>
                      <div>z(entropy): {item.z_scores.entropy}</div>
                      <div>z(failure): {item.z_scores.failure_rate}</div>
                      <div>z(targets): {item.z_scores.target_spread}</div>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </>
  );
};
