export type CallerRbacRoleName = "analyst" | "tier2_analyst" | "admin";

export interface CallerRbacRoleInfo {
  role: CallerRbacRoleName;
  analystId: string;
  canLaunchSwarm: boolean;
  canManageStandingCron: boolean;
  canManageAdminPolicy: boolean;
}

export interface AiTaskRoutingConfig {
  triage_fast_model: string;
  chat_tool_model: string;
  reasoning_lead_model: string;
  learn_model: string;
  verifier_report_model: string;
  embedding_model: string;
  naming_model?: string;
  non_tool_models: string[];
  model_context_limits: Record<string, number>;
  failover_chain: string[];
  llm_bypass_proxy: boolean;
}

export type SwarmRole =
  | "coordinator"
  | "siem_hunter"
  | "edr_forensics"
  | "ti_osint"
  | "cloud_saas"
  | "sigma_engineer"
  | "skeptic_verifier";

export interface SwarmMission {
  id: string;
  workspace_id: string;
  tenant_id: string;
  scope_type: string;
  scope_id: string;
  sub_id: string;
  title: string;
  objective: string;
  status: string;
  coordinator_model: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  completed_at?: string | null;
}

export interface SwarmEvidenceItem {
  id: string;
  source: string;
  summary: string;
  entities: string[];
  confidence: number;
  observed_at: string;
  verdict?: "confirmed" | "disputed" | "inconclusive";
  bisection_window?: string;
}

export interface SwarmWorkerState {
  id: string;
  mission_id: string;
  workspace_id: string;
  tenant_id: string;
  role: SwarmRole;
  name: string;
  provider?: string;
  model_id: string;
  status: string;
  task_summary: string;
  output_summary: string;
  evidence: SwarmEvidenceItem[];
  started_at: string;
  updated_at: string;
  completed_at?: string | null;
  thinking_text?: string;
  latency_ms?: number;
  bisection_window?: string;
}

export interface SwarmPlanMessage {
  role: "user" | "assistant" | "system";
  content: string;
  timestamp?: string;
}

export interface AccessibleSwarmModel {
  provider: string;
  model_id: string;
  label: string;
  source: "live_probe" | "configured_default" | string;
  supports_tools: boolean;
}

export interface AccessibleSwarmModelsReport {
  models: AccessibleSwarmModel[];
  configured_providers: string[];
  probed: boolean;
  default_provider: string;
  default_model: string;
  warnings: string[];
}

export interface SwarmWorkerAssignment {
  role: SwarmRole;
  name?: string;
  provider?: string;
  model_id?: string;
  enabled: boolean;
  task_summary?: string;
  instruction?: string;
}

export interface SwarmDraftPlan {
  objective: string;
  summary?: string;
  assistant_reply?: string;
  coordinator_provider?: string;
  coordinator_model?: string;
  enabled_integrations: string[];
  recommended_workers?: SwarmWorkerAssignment[];
  workers?: SwarmWorkerAssignment[];
  ready_to_launch: boolean;
  propose_plan?: boolean;
  notes?: string;
}

export interface SwarmPlanResponse {
  reply?: string;
  assistant_reply?: string;
  draft?: SwarmDraftPlan;
  should_launch?: boolean;
}

export interface SwarmKickoffContext {
  scopeType: "channel" | "queue";
  scopeId: string;
  scopeLabel?: string;
  tenantId?: string;
  initialMessage?: string;
}

export interface SwarmBoardEvent {
  id: string;
  mission_id: string;
  workspace_id: string;
  tenant_id: string;
  author: string;
  role?: SwarmRole | null;
  event_kind: string;
  content: string;
  evidence: SwarmEvidenceItem[];
  created_at: string;
}

export interface SwarmMissionDetail {
  mission: SwarmMission;
  workers: SwarmWorkerState[];
  events: SwarmBoardEvent[];
  evidence: SwarmEvidenceItem[];
}

export interface SwarmSchedule {
  id: string;
  kind: "watch" | "cron" | string;
  cron_expr: string;
  timezone: string;
  ttl_secs?: number | null;
  enabled: boolean;
  approved_by?: string | null;
  workspace_id: string;
  tenant_id: string;
  prompt: string;
  last_run_at?: string | null;
  next_run_at?: string | null;
  created_by: string;
  created_at: string;
}

export interface SwarmEscalationRequest {
  id: string;
  workspace_id: string;
  tenant_id: string;
  scope_type: string;
  scope_id: string;
  requested_by: string;
  reason: string;
  status: string;
  created_at: string;
}

export type SwarmStreamEvent =
  | {
      event: "missionStarted";
      data: {
        missionId: string;
        title: string;
        coordinatorModel: string;
      };
    }
  | {
      event: "workerSpawned";
      data: {
        missionId: string;
        workerId: string;
        role: SwarmRole;
        name: string;
        provider?: string;
        modelId: string;
      };
    }
  | {
      event: "workerProgress";
      data: {
        missionId: string;
        workerId: string;
        status: string;
        summary: string;
        provider?: string;
        modelId?: string;
        thinkingDelta?: string;
        latencyMs?: number;
        bisectionWindow?: string;
      };
    }
  | {
      event: "boardPosted";
      data: {
        missionId: string;
        event: SwarmBoardEvent;
      };
    }
  | {
      event: "missionCompleted";
      data: {
        missionId: string;
        status: string;
        summary: string;
      };
    }
  | {
      event: "missionError";
      data: {
        missionId: string;
        error: string;
      };
    };

export interface ScenarioEvalResult {
  scenario_id: string;
  category: string;
  expected_tp: boolean;
  predicted_tp: boolean;
  predicted_verdict: string;
  expected_severity: string;
  predicted_severity: string;
  severity_matched: boolean;
  mitre_f1: number;
  entity_recall: number;
  latency_ms: number;
}

export interface BenchmarkMetrics {
  total_scenarios: number;
  tp: number;
  fp: number;
  tn: number;
  fn_count: number;
  precision: number;
  recall: number;
  f1: number;
  false_positive_rate: number;
  severity_match_rate: number;
  mitre_f1: number;
  entity_recall: number;
  p50_ms: number;
  p95_ms: number;
}

export interface BenchmarkReport {
  schema_version: string;
  mode: string;
  metrics: BenchmarkMetrics;
  scenarios: ScenarioEvalResult[];
}
