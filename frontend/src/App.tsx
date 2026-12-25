import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Bot,
  FlaskConical,
  KeyRound,
  LogIn,
  LogOut,
  Radar,
  RefreshCw,
  Shield,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import { getApiKey, setApiKey, setJwtToken, socApi } from "./api/client";
import { AlertsTab } from "./components/AlertsTab";
import { AnomaliesTab } from "./components/AnomaliesTab";
import { CopilotTab } from "./components/CopilotTab";
import { EvalsTab } from "./components/EvalsTab";
import { EventsTab } from "./components/EventsTab";
import { OverviewTab } from "./components/OverviewTab";
import type {
  AIEvalsResponse,
  AlertItem,
  AnomalyResponse,
  AuthSession,
  DashboardSummary,
  DetectionRule,
  SecurityEvent,
  SimulationScenario,
} from "./types/soc";

type TabId = "overview" | "alerts" | "anomalies" | "events" | "copilot" | "evals";

export default function App() {
  const [tab, setTab] = useState<TabId>("overview");
  const [online, setOnline] = useState<boolean>(false);
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [anomalies, setAnomalies] = useState<AnomalyResponse | null>(null);
  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [scenarios, setScenarios] = useState<SimulationScenario[]>([]);
  const [evals, setEvals] = useState<AIEvalsResponse | null>(null);
  const [session, setSession] = useState<AuthSession | null>(null);

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const [showAuthBox, setShowAuthBox] = useState(false);
  const [apiKeyInput, setApiKeyInput] = useState(getApiKey());
  const [username, setUsername] = useState("analyst");
  const [password, setPassword] = useState("SentinelAnalyst!2026");

  const notify = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => {
      setToast((prev) => (prev === msg ? null : prev));
    }, 3600);
  }, []);

  const loadAll = useCallback(async () => {
    try {
      await socApi.health();
      setOnline(true);

      const [sumRes, alertRes, eventRes, anomRes, ruleRes, scenRes, evalRes, meRes] =
        await Promise.all([
          socApi.dashboardSummary(),
          socApi.listAlerts(),
          socApi.listEvents({ limit: 150 }),
          socApi.getAnomalies(),
          socApi.listRules(),
          socApi.listScenarios(),
          socApi.getEvals(),
          socApi.whoami(),
        ]);

      setSummary(sumRes);
      setAlerts(alertRes.alerts);
      setEvents(eventRes.events);
      setAnomalies(anomRes);
      setRules(ruleRes.rules);
      setScenarios(scenRes.scenarios);
      setEvals(evalRes);
      setSession(meRes);
    } catch (err: unknown) {
      setOnline(false);
      notify(`API connection issue: ${(err as Error).message}`);
    }
  }, [notify]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleRunScenario = async (scenarioId: string) => {
    setBusyAction(scenarioId);
    try {
      const res = await socApi.runScenario(scenarioId);
      notify(
        `Simulated '${scenarioId}': ${res.events_injected} events ingested, ${res.detection.alerts_saved} new alerts`
      );
      await loadAll();
    } catch (err: unknown) {
      notify(`Simulation failed: ${(err as Error).message}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleRunDetection = async () => {
    setBusyAction("detect");
    try {
      const res = await socApi.runDetection();
      notify(
        `Detection complete: ${res.result.alerts_saved} new alerts (${res.result.duplicates_skipped} skipped)`
      );
      await loadAll();
    } catch (err: unknown) {
      notify(`Detection failed: ${(err as Error).message}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleJwtLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await socApi.login(username, password);
      setShowAuthBox(false);
      notify(`Signed in via JWT as ${res.user.username} (${res.user.role})`);
      await loadAll();
    } catch (err: unknown) {
      notify(`JWT Login failed: ${(err as Error).message}`);
    }
  };

  const handleLogoutJwt = () => {
    setJwtToken(null);
    notify("JWT cleared — switched to local API Key auth");
    loadAll();
  };

  const handleSaveKey = (e: React.FormEvent) => {
    e.preventDefault();
    setApiKey(apiKeyInput);
    setShowAuthBox(false);
    notify("API key updated — refreshing SOC data");
    loadAll();
  };

  const openCount = alerts.filter(
    (a) => a.status === "open" || a.status === "investigating"
  ).length;

  return (
    <div className="soc-shell">
      {/* Sidebar */}
      <aside className="soc-sidebar">
        <div>
          <div className="brand-box">
            <div className="brand-icon">
              <Shield size={20} />
            </div>
            <div>
              <div className="brand-title">SentinelAI</div>
              <div className="brand-sub">AI Cyber SOC v0.3</div>
            </div>
          </div>

          <nav className="nav-list">
            <button
              className={`nav-btn ${tab === "overview" ? "active" : ""}`}
              onClick={() => setTab("overview")}
            >
              <span className="nav-btn-left">
                <Activity size={16} />
                SOC Overview
              </span>
            </button>

            <button
              className={`nav-btn ${tab === "alerts" ? "active" : ""}`}
              onClick={() => setTab("alerts")}
            >
              <span className="nav-btn-left">
                <ShieldAlert size={16} />
                Alerts & AI Triage
              </span>
              {openCount > 0 && <span className="nav-pill">{openCount}</span>}
            </button>

            <button
              className={`nav-btn ${tab === "anomalies" ? "active" : ""}`}
              onClick={() => setTab("anomalies")}
            >
              <span className="nav-btn-left">
                <Radar size={16} />
                ML Anomaly Radar
              </span>
            </button>

            <button
              className={`nav-btn ${tab === "events" ? "active" : ""}`}
              onClick={() => setTab("events")}
            >
              <span className="nav-btn-left">
                <Terminal size={16} />
                Telemetry Logs
              </span>
            </button>

            <button
              className={`nav-btn ${tab === "copilot" ? "active" : ""}`}
              onClick={() => setTab("copilot")}
            >
              <span className="nav-btn-left">
                <Bot size={16} />
                AI Copilot & RAG
              </span>
            </button>

            <button
              className={`nav-btn ${tab === "evals" ? "active" : ""}`}
              onClick={() => setTab("evals")}
            >
              <span className="nav-btn-left">
                <FlaskConical size={16} />
                AI / ML Evals
              </span>
            </button>
          </nav>
        </div>

        <div className="sidebar-footer">
          <div className="status-chip">
            <span className={`pulse-dot ${online ? "" : "offline"}`} />
            <span>
              Backend:{" "}
              <strong style={{ color: online ? "#6ee7b7" : "#fca5a5" }}>
                {online ? "ONLINE" : "OFFLINE"}
              </strong>
            </span>
          </div>

          {session && (
            <div className="status-chip mono" style={{ fontSize: 11 }}>
              <span>
                {session.username} ({session.role} • {session.auth_type})
              </span>
            </div>
          )}

          <div style={{ display: "flex", gap: 6 }}>
            <button
              className="btn btn-sm"
              style={{ flex: 1 }}
              onClick={() => setShowAuthBox((v) => !v)}
            >
              <KeyRound size={13} />
              Auth / JWT
            </button>
            {session?.auth_type === "jwt" && (
              <button className="btn btn-sm" onClick={handleLogoutJwt} title="Logout JWT">
                <LogOut size={13} />
              </button>
            )}
          </div>

          {showAuthBox && (
            <div
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 8,
                padding: 10,
                borderRadius: 9,
                background: "rgba(6, 9, 17, 0.9)",
                border: "1px solid var(--border-subtle)",
              }}
            >
              <form onSubmit={handleJwtLogin} style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <div style={{ fontSize: 11, color: "var(--cyan)" }}>JWT Analyst Login</div>
                <input
                  className="input"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="username"
                />
                <input
                  className="input"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="password"
                />
                <button type="submit" className="btn btn-primary btn-sm">
                  <LogIn size={12} />
                  Sign in (JWT)
                </button>
              </form>

              <form
                onSubmit={handleSaveKey}
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: 6,
                  borderTop: "1px solid var(--border-subtle)",
                  paddingTop: 8,
                }}
              >
                <div style={{ fontSize: 11, color: "var(--text-muted)" }}>Or X-API-Key</div>
                <input
                  className="input"
                  type="password"
                  value={apiKeyInput}
                  onChange={(e) => setApiKeyInput(e.target.value)}
                  placeholder="X-API-Key"
                />
                <button type="submit" className="btn btn-sm">
                  Save API Key
                </button>
              </form>
            </div>
          )}
        </div>
      </aside>

      {/* Main Content */}
      <main className="soc-main">
        <header className="soc-topbar">
          <div>
            <h1 className="topbar-title">
              {tab === "overview" && "Security Operations Command Center"}
              {tab === "alerts" && "Alert Triage & AI Investigation Agent"}
              {tab === "anomalies" && "Isolation Forest + Behavioral ML Radar"}
              {tab === "events" && "Live Telemetry Explorer"}
              {tab === "copilot" && "AI SOC Copilot & Hybrid Vector RAG"}
              {tab === "evals" && "AI / ML Evaluation & Grounding Benchmarks"}
            </h1>
            <p className="topbar-subtitle">
              Real-time log correlation, Isolation Forest anomaly detection, hybrid RAG & human-in-the-loop response
            </p>
          </div>

          <div className="topbar-actions">
            <button className="btn btn-sm" onClick={loadAll}>
              <RefreshCw size={13} />
              Refresh
            </button>
          </div>
        </header>

        <div className="soc-content">
          {tab === "overview" && (
            <OverviewTab
              summary={summary}
              scenarios={scenarios}
              busyAction={busyAction}
              onRunScenario={handleRunScenario}
              onRunDetection={handleRunDetection}
              onNavigate={setTab}
            />
          )}

          {tab === "alerts" && (
            <AlertsTab alerts={alerts} onRefresh={loadAll} onNotify={notify} />
          )}

          {tab === "anomalies" && <AnomaliesTab data={anomalies} />}

          {tab === "events" && (
            <EventsTab events={events} onRefresh={loadAll} onNotify={notify} />
          )}

          {tab === "copilot" && <CopilotTab rules={rules} />}

          {tab === "evals" && <EvalsTab evals={evals} onRefresh={loadAll} />}
        </div>
      </main>

      {toast && <div className="toast-banner">{toast}</div>}
    </div>
  );
}
