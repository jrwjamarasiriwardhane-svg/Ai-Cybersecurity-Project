import type {
  AIEvalsResponse,
  AlertItem,
  AnomalyResponse,
  AuthSession,
  CopilotResponse,
  DashboardSummary,
  DetectionRule,
  InvestigationReport,
  RagCitation,
  SecurityEvent,
  SimulationScenario,
} from "../types/soc";

const STORAGE_KEY = "sentinelai_api_key";
const JWT_STORAGE_KEY = "sentinelai_jwt_token";
const BASE_URL = import.meta.env.VITE_API_BASE_URL || "/api/v1";

export function getApiKey(): string {
  return localStorage.getItem(STORAGE_KEY) || "change-this-local-lab-key";
}

export function setApiKey(key: string): void {
  localStorage.setItem(STORAGE_KEY, key.trim());
}

export function getJwtToken(): string | null {
  return localStorage.getItem(JWT_STORAGE_KEY);
}

export function setJwtToken(token: string | null): void {
  if (token) {
    localStorage.setItem(JWT_STORAGE_KEY, token);
  } else {
    localStorage.removeItem(JWT_STORAGE_KEY);
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const jwt = getJwtToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "X-API-Key": getApiKey(),
    ...(options.headers as Record<string, string> | undefined),
  };
  if (jwt) {
    headers["Authorization"] = `Bearer ${jwt}`;
  }

  const res = await fetch(`${BASE_URL}${path}`, {
    ...options,
    headers,
  });

  if (!res.ok) {
    if (res.status === 401 && jwt) {
      setJwtToken(null);
    }
    let message = `HTTP ${res.status}`;
    try {
      const err = await res.json();
      message = err.detail || message;
    } catch {
      // ignore json parse failure
    }
    throw new Error(message);
  }

  return res.json() as Promise<T>;
}

export const socApi = {
  health: () => request<{ status: string; service: string }>("/health"),

  login: async (username: string, password: string) => {
    const res = await request<{
      access_token: string;
      token_type: string;
      expires_in_minutes: number;
      user: { username: string; role: string };
    }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    setJwtToken(res.access_token);
    return res;
  },

  whoami: () => request<AuthSession>("/auth/me"),

  dashboardSummary: () => request<DashboardSummary>("/soc/dashboard/summary"),

  listRules: () => request<{ count: number; rules: DetectionRule[] }>("/soc/rules"),

  listScenarios: () =>
    request<{ scenarios: SimulationScenario[] }>("/soc/simulator/scenarios"),

  runScenario: (scenarioId: string) =>
    request<{
      scenario: string;
      events_injected: number;
      detection: {
        events_analyzed: number;
        alerts_detected: number;
        alerts_saved: number;
        duplicates_skipped: number;
      };
    }>("/soc/simulator/run", {
      method: "POST",
      body: JSON.stringify({ scenario_id: scenarioId, auto_detect: true }),
    }),

  runDetection: () =>
    request<{
      status: string;
      message: string;
      result: {
        events_analyzed: number;
        alerts_detected: number;
        alerts_saved: number;
        duplicates_skipped: number;
      };
    }>("/detection/run", { method: "POST" }),

  listAlerts: (severity?: string, status?: string) => {
    const params = new URLSearchParams({ limit: "200" });
    if (severity) params.set("severity", severity);
    if (status) params.set("status", status);
    return request<{ status: string; count: number; alerts: AlertItem[] }>(
      `/alerts/?${params.toString()}`
    );
  },

  updateAlert: (
    alertId: number,
    payload: { status?: string; analyst_notes?: string }
  ) =>
    request<{ status: string; alert: AlertItem }>(`/alerts/${alertId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  listEvents: (params: {
    limit?: number;
    source?: string;
    search?: string;
  } = {}) => {
    const qs = new URLSearchParams({ limit: String(params.limit || 150) });
    if (params.source) qs.set("source", params.source);
    if (params.search) qs.set("search", params.search);
    return request<{ count: number; events: SecurityEvent[] }>(
      `/events?${qs.toString()}`
    );
  },

  ingestEvent: (event: Omit<SecurityEvent, "id">) =>
    request<{ accepted: number }>("/events", {
      method: "POST",
      body: JSON.stringify({ events: [event] }),
    }),

  getAnomalies: () => request<AnomalyResponse>("/ai/anomalies?limit=500"),

  getEvals: () => request<AIEvalsResponse>("/ai/evals"),

  investigateAlert: (alertId: number) =>
    request<{ status: string; investigation: InvestigationReport }>(
      `/ai/investigate/${alertId}`,
      { method: "POST" }
    ),

  getInvestigation: (alertId: number) =>
    request<{ investigation: InvestigationReport }>(
      `/ai/investigations/${alertId}`
    ),

  decideInvestigation: (
    alertId: number,
    decision: "approved" | "dismissed",
    analyst = "SOC Analyst"
  ) =>
    request<{ status: string; investigation: InvestigationReport }>(
      `/ai/investigations/${alertId}/decision`,
      {
        method: "POST",
        body: JSON.stringify({ decision, analyst }),
      }
    ),

  askCopilot: (question: string) =>
    request<CopilotResponse>("/ai/ask", {
      method: "POST",
      body: JSON.stringify({ question }),
    }),

  searchRag: (query: string) =>
    request<{ query: string; count: number; results: RagCitation[] }>(
      `/ai/rag/search?q=${encodeURIComponent(query)}&top_k=6`
    ),
};
