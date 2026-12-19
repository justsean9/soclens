import type { ToolTrace } from "../types";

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

export interface SwarmBudgetConfig {
  max_phases: number;
  max_total_tool_calls: number;
  max_wall_clock_secs: number;
  max_total_tokens: number;
}

export interface SwarmUsageStats {
  phases_completed: number;
  tool_calls_used: number;
  estimated_tokens_used: number;
  elapsed_secs: number;
}

export type SwarmEvidenceVerdict = "confirmed" | "disputed" | "inconclusive";

export interface SwarmHypothesis {
  id: string;
  mission_id: string;
  workspace_id: string;
  tenant_id: string;
  statement: string;
  kind: "attack" | "benign_alternative" | string;
  status: "open" | "confirmed" | "refuted" | "inconclusive" | string;
  confidence: number;
  supporting_evidence_ids: string[];
  refuting_evidence_ids: string[];
  verifier_note: string;
  updated_at: string;
}

export interface SwarmTaskNode {
  id: string;
  mission_id: string;
  workspace_id: string;
  tenant_id: string;
  phase_index: number;
  role: SwarmRole;
  worker_name: string;
  title: string;
  instruction: string;
  target_entities: string[];
  depends_on: string[];
  status: "pending" | "blocked" | "in_progress" | "completed" | "failed" | "cancelled" | string;
  assigned_worker_id?: string | null;
  result_summary: string;
  retry_count: number;
  created_at: string;
  updated_at: string;
}

export interface SwarmArtifactRecord {
  id: string;
  mission_id: string;
  workspace_id: string;
  tenant_id: string;
  worker_id: string;
  tool_name: string;
  summary: string;
  redacted_payload: string;
  byte_len: number;
  entities: string[];
  bisection_window?: string | null;
  created_at: string;
}

export interface SwarmSequencedEvent {
  mission_id: string;
  seq_id: number;
  event: SwarmStreamEvent;
  created_at: string;
}

export interface SwarmCloseoutHandoff {
  closeout_markdown: string;
  sigma_rules: string[];
  confirmed_entities: string[];
}

export interface SwarmEntityEdge {
  source: string;
  target: string;
  relation?: string;
  weight?: number;
}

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
  phase_index?: number;
  max_phases?: number;
  budget?: SwarmBudgetConfig;
  usage?: SwarmUsageStats;
  seed_context?: Record<string, unknown>;
  final_report_md?: string;
  last_seq_id?: number;
}

export interface SwarmEvidenceItem {
  id: string;
  source: string;
  summary: string;
  entities: string[];
  confidence: number;
  observed_at: string;
  verdict?: SwarmEvidenceVerdict | null;
  bisection_window?: string;
  artifact_id?: string | null;
}

export interface SwarmWorkerState {
  id: string;
  mission_id: string;
  workspace_id: string;
  tenant_id: string;
  task_id?: string;
  phase_index?: number;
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
  tool_traces?: ToolTrace[];
  checkpoint_messages_json?: string;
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
  subId?: string;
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
  hypotheses?: SwarmHypothesis[];
  tasks?: SwarmTaskNode[];
  last_seq_id?: number;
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
  leased_by?: string | null;
  lease_until?: string | null;
  expires_at?: string | null;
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
    }
  | {
      event: "phaseStarted";
      data: {
        missionId: string;
        phaseIndex: number;
        maxPhases: number;
        label: string;
      };
    }
  | {
      event: "hypothesisUpdated";
      data: {
        missionId: string;
        hypothesis: SwarmHypothesis;
      };
    }
  | {
      event: "taskUpdated";
      data: {
        missionId: string;
        task: SwarmTaskNode;
      };
    }
  | {
      event: "workerToolTrace";
      data: {
        missionId: string;
        workerId: string;
        trace: ToolTrace;
      };
    };
