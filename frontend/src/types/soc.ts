export interface SecurityEvent {
  id: number;
  timestamp: string;
  source: string;
  event_type: string;
  host: string;
  username?: string | null;
  src_ip?: string | null;
  message: string;
  raw?: string | null;
  created_at?: string;
}

export interface AlertItem {
  id: number;
  fingerprint: string;
  rule_id: string;
  rule_name: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | string;
  username?: string | null;
  source_ip?: string | null;
  host?: string | null;
  mitre_tactic?: string | null;
  mitre_technique?: string | null;
  risk_score?: number;
  time_window_minutes?: number | null;
  failed_attempts?: number | null;
  explanation: string;
  confidence?: number | null;
  event_ids: number[];
  status: "open" | "investigating" | "resolved" | "false_positive" | string;
  analyst_notes?: string | null;
  created_at: string;
  updated_at?: string | null;
}

export interface AttackChainStep {
  event_id: number;
  timestamp: string;
  source: string;
  event_type: string;
  host: string;
  username?: string | null;
  src_ip?: string | null;
  summary: string;
  is_primary_evidence: boolean;
}

export interface RagCitation {
  id: string;
  title: string;
  mitre_id: string;
  category: string;
  relevance_score: number;
  bm25_score?: number;
  vector_score?: number;
  rrf_score?: number;
  guidance?: string;
  content?: string;
}

export interface ContainmentAction {
  action_id: string;
  title: string;
  target: string;
  risk_impact: string;
  command_preview: string;
  requires_human_approval: boolean;
}

export interface InvestigationReport {
  id: number;
  alert_id: number;
  engine_mode: string;
  risk_score: number;
  verdict: string;
  executive_summary: string;
  attack_chain: AttackChainStep[];
  cited_event_ids: number[];
  mitre_mappings: { tactic: string; technique: string }[];
  rag_citations: RagCitation[];
  containment_actions: ContainmentAction[];
  approval_status: "pending_approval" | "approved" | "dismissed" | string;
  approved_by?: string | null;
  created_at: string;
  updated_at: string;
}

export interface AnomalyProfile {
  entity_type: "source_ip" | "host" | string;
  entity: string;
  event_count: number;
  burst_velocity: number;
  failure_ratio: number;
  priv_ratio: number;
  off_hours_ratio: number;
  suspicious_ratio: number;
  avg_entropy: number;
  distinct_targets: number;
  distinct_hosts: number;
  success_after_failure: boolean;
  sample_event_ids: number[];
  anomaly_score: number;
  iforest_score?: number;
  statistical_score?: number;
  iforest_outlier?: boolean;
  risk_level: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | string;
  z_scores: {
    velocity: number;
    entropy: number;
    failure_rate: number;
    target_spread: number;
  };
  contributing_factors: string[];
}

export interface AnomalyResponse {
  total_events_profiled: number;
  model_architecture?: string;
  baseline_stats: {
    unique_ips: number;
    unique_hosts: number;
    unique_users: number;
    global_failure_rate: number;
  };
  anomalies: AnomalyProfile[];
}

export interface DashboardSummary {
  kpis: {
    total_events: number;
    total_alerts: number;
    open_alerts: number;
    critical_high_alerts: number;
    investigations_completed: number;
    peak_anomaly_score: number;
    ai_mode: string;
  };
  severity_breakdown: Record<string, number>;
  status_breakdown: Record<string, number>;
  source_breakdown: Record<string, number>;
  mitre_tactics: { tactic: string; count: number }[];
  top_source_ips: { ip: string; events: number }[];
  top_targeted_users: { username: string; events: number }[];
  timeline: { time: string; normal: number; suspicious: number }[];
  top_anomalies: AnomalyProfile[];
}

export interface DetectionRule {
  rule_id: string;
  name: string;
  description: string;
  threshold: number;
  window_minutes: number;
  severity: string;
  confidence: number;
  risk_score: number;
  mitre_tactic: string;
  mitre_technique: string;
}

export interface SimulationScenario {
  id: string;
  name: string;
  description: string;
  mitre: string[];
}

export interface CopilotResponse {
  question: string;
  engine_mode: string;
  answer: string;
  cited_event_ids: number[];
  related_alerts: number[];
  rag_sources: { id: string; title: string; mitre_id: string }[];
}

export interface AIEvalsResponse {
  evaluated_at: string;
  ml_classifier: {
    model_name: string;
    features_count: number;
    feature_names: string[];
    test_samples: number;
    positive_samples: number;
    negative_samples: number;
    precision: number;
    recall: number;
    f1_score: number;
    roc_auc: number;
    confusion_matrix: { tp: number; fp: number; tn: number; fn: number };
  };
  rag_retrieval: {
    retriever_type: string;
    corpus_size: number;
    benchmark_queries: number;
    top_1_accuracy: number;
    recall_at_3: number;
    mrr: number;
    cases: {
      query: string;
      expected_id: string;
      top_result_id: string | null;
      rank: number | null;
      passed: boolean;
    }[];
  };
  agent_grounding: {
    investigations_audited: number;
    total_citations_checked?: number;
    citation_precision: number;
    hallucinated_citations: number;
    hitl_compliance_rate: number;
    status: string;
  };
}

export interface AuthSession {
  username: string;
  role: string;
  auth_type: string;
}
