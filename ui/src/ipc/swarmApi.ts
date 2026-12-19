import { Channel, invoke } from "@tauri-apps/api/core";
import type {
  AccessibleSwarmModelsReport,
  CallerRbacRoleInfo,
  CallerRbacRoleName,
  ChatMessage,
  LearningProposalCard,
  SwarmArtifactRecord,
  SwarmBudgetConfig,
  SwarmCloseoutHandoff,
  SwarmDraftPlan,
  SwarmEscalationRequest,
  SwarmMission,
  SwarmMissionDetail,
  SwarmPlanMessage,
  SwarmPlanResponse,
  SwarmSchedule,
  SwarmSequencedEvent,
  SwarmStreamEvent,
  SwarmWorkerAssignment,
} from "../types";

export interface DevPreviewSwarmBridge {
  startWithChannel: (
    args: Record<string, unknown>,
    onEvent?: (evt: SwarmStreamEvent) => void,
  ) => SwarmMission;
  resumeWithChannel?: (
    args: Record<string, unknown>,
    onEvent?: (evt: SwarmStreamEvent) => void,
  ) => SwarmMission;
  setRole?: (role: CallerRbacRoleName) => CallerRbacRoleInfo;
}

declare global {
  interface Window {
    __SOCLENS_DEV_SWARM_BRIDGE__?: DevPreviewSwarmBridge;
  }
}

export function createSwarmApi(
  ipcInvoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>,
  isLiveTauriRuntime: () => boolean,
) {
  return {
    getCallerRbacRole: () => ipcInvoke<CallerRbacRoleInfo>("get_caller_rbac_role"),
    setDevPreviewRbacRole: async (role: CallerRbacRoleName): Promise<CallerRbacRoleInfo> => {
      if (isLiveTauriRuntime()) {
        throw new Error("Dev preview RBAC switcher is disabled in live Tauri runtime.");
      }
      if (typeof window !== "undefined" && window.__SOCLENS_DEV_SWARM_BRIDGE__?.setRole) {
        return window.__SOCLENS_DEV_SWARM_BRIDGE__.setRole(role);
      }
      return {
        role,
        analystId: "dev.analyst",
        canLaunchSwarm: role === "tier2_analyst" || role === "admin",
        canManageStandingCron: role === "admin",
        canManageAdminPolicy: role === "admin",
      };
    },
    listSwarmMissions: (workspaceId: string, tenantId?: string) =>
      ipcInvoke<SwarmMission[]>("list_swarm_missions", {
        workspaceId,
        ...(tenantId ? { tenantId } : {}),
      }),
    getSwarmMissionDetail: (workspaceId: string, tenantId: string, missionId: string) =>
      ipcInvoke<SwarmMissionDetail>("get_swarm_mission_detail", {
        workspaceId,
        tenantId,
        missionId,
      }),
    requestTier2SwarmEscalation: (
      workspaceId: string,
      scopeType: string,
      scopeId: string,
      reason: string,
    ) =>
      ipcInvoke<SwarmEscalationRequest>("request_tier2_swarm_escalation", {
        workspaceId,
        scopeType,
        scopeId,
        reason,
      }),
    listSwarmEscalations: (workspaceId: string, tenantId?: string) =>
      ipcInvoke<SwarmEscalationRequest[]>("list_swarm_escalations", {
        workspaceId,
        ...(tenantId ? { tenantId } : {}),
      }),
    listSwarmAccessibleModels: (forceRefresh?: boolean) =>
      ipcInvoke<AccessibleSwarmModelsReport>(
        "list_swarm_accessible_models",
        forceRefresh !== undefined ? { forceRefresh } : {},
      ),
    planSwarmMission: (
      workspaceId: string,
      tenantId: string,
      scopeType: "channel" | "queue",
      scopeId: string,
      messages: SwarmPlanMessage[],
      currentDraft?: SwarmDraftPlan | null,
      subId?: string,
    ) => {
      let sanitizedDraft: SwarmDraftPlan | undefined;
      if (currentDraft) {
        const { workers, ...rest } = currentDraft;
        sanitizedDraft = {
          ...rest,
          recommended_workers:
            Array.isArray(currentDraft.recommended_workers) &&
            currentDraft.recommended_workers.length > 0
              ? currentDraft.recommended_workers
              : Array.isArray(workers)
                ? workers
                : [],
        };
      }
      return ipcInvoke<SwarmDraftPlan | SwarmPlanResponse>("plan_swarm_mission", {
        workspaceId,
        tenantId,
        scopeType,
        scopeId,
        ...(subId ? { subId } : {}),
        messages,
        ...(sanitizedDraft ? { currentDraft: sanitizedDraft } : {}),
      });
    },
    startSwarmMission: async (
      params: {
        workspaceId: string;
        scopeType: string;
        scopeId: string;
        subId?: string;
        tenantId: string;
        objective: string;
        maxWorkers?: number;
        workerOverrides?: SwarmWorkerAssignment[];
        budget?: SwarmBudgetConfig;
      },
      onEvent: (evt: SwarmStreamEvent) => void,
    ): Promise<SwarmMission> => {
      const channel = new Channel<SwarmStreamEvent>();
      channel.onmessage = onEvent;
      if (!isLiveTauriRuntime() && typeof window !== "undefined" && window.__SOCLENS_DEV_SWARM_BRIDGE__) {
        return window.__SOCLENS_DEV_SWARM_BRIDGE__.startWithChannel(
          {
            workspaceId: params.workspaceId,
            scopeType: params.scopeType,
            scopeId: params.scopeId,
            ...(params.subId ? { subId: params.subId } : {}),
            tenantId: params.tenantId,
            objective: params.objective,
            ...(params.maxWorkers !== undefined ? { maxWorkers: params.maxWorkers } : {}),
            ...(params.workerOverrides ? { workerOverrides: params.workerOverrides } : {}),
            ...(params.budget !== undefined ? { budget: params.budget } : {}),
          },
          (evt) => channel.onmessage(evt),
        );
      }
      return invoke<SwarmMission>("start_swarm_mission", {
        workspaceId: params.workspaceId,
        scopeType: params.scopeType,
        scopeId: params.scopeId,
        ...(params.subId ? { subId: params.subId } : {}),
        tenantId: params.tenantId,
        objective: params.objective,
        ...(params.maxWorkers !== undefined ? { maxWorkers: params.maxWorkers } : {}),
        ...(params.workerOverrides ? { workerOverrides: params.workerOverrides } : {}),
        ...(params.budget !== undefined ? { budget: params.budget } : {}),
        onEvent: channel,
      });
    },
    resumeSwarmMission: async (
      workspaceId: string,
      tenantId: string,
      missionId: string,
      onEvent?: (evt: SwarmStreamEvent) => void,
    ): Promise<SwarmMission> => {
      const channel = new Channel<SwarmStreamEvent>();
      if (onEvent) channel.onmessage = onEvent;
      if (
        !isLiveTauriRuntime() &&
        typeof window !== "undefined" &&
        window.__SOCLENS_DEV_SWARM_BRIDGE__?.resumeWithChannel
      ) {
        return window.__SOCLENS_DEV_SWARM_BRIDGE__.resumeWithChannel(
          { workspaceId, tenantId, missionId },
          (evt) => channel.onmessage(evt),
        );
      }
      return invoke<SwarmMission>("resume_swarm_mission", {
        workspaceId,
        tenantId,
        missionId,
        onEvent: channel,
      });
    },
    getSwarmEventsSince: (
      workspaceId: string,
      tenantId: string,
      missionId: string,
      afterSeqId: number,
      limit?: number | null,
    ) =>
      ipcInvoke<SwarmSequencedEvent[]>("get_swarm_events_since", {
        workspaceId,
        tenantId,
        missionId,
        afterSeqId,
        limit: limit ?? null,
      }),
    getSwarmArtifact: (workspaceId: string, tenantId: string, artifactId: string) =>
      ipcInvoke<SwarmArtifactRecord>("get_swarm_artifact", {
        workspaceId,
        tenantId,
        artifactId,
      }),
    formatSwarmCloseoutHandoff: (workspaceId: string, tenantId: string, missionId: string) =>
      ipcInvoke<SwarmCloseoutHandoff>("format_swarm_closeout_handoff", {
        workspaceId,
        tenantId,
        missionId,
      }),
    postSwarmSummaryToChat: (workspaceId: string, tenantId: string, missionId: string) =>
      ipcInvoke<ChatMessage>("post_swarm_summary_to_chat", {
        workspaceId,
        tenantId,
        missionId,
      }),
    proposeSwarmLearnings: (workspaceId: string, tenantId: string, missionId: string) =>
      ipcInvoke<LearningProposalCard>("propose_swarm_learnings", {
        workspaceId,
        tenantId,
        missionId,
      }),
    steerSwarmWorker: (
      workspaceId: string,
      tenantId: string,
      missionId: string,
      workerRole: string,
      instruction: string,
    ) =>
      ipcInvoke<void>("steer_swarm_worker", {
        workspaceId,
        tenantId,
        missionId,
        workerRole,
        instruction,
      }),
    stopSwarmMission: (workspaceId: string, tenantId: string, missionId: string) =>
      ipcInvoke<void>("stop_swarm_mission", { workspaceId, tenantId, missionId }),
    createSwarmSchedule: (params: {
      workspaceId: string;
      tenantId: string;
      kind: "watch" | "cron";
      prompt: string;
      cronExpr?: string;
      timezone: string;
      ttlSecs?: number;
    }) =>
      ipcInvoke<SwarmSchedule>("create_swarm_schedule", {
        workspaceId: params.workspaceId,
        tenantId: params.tenantId,
        kind: params.kind,
        prompt: params.prompt,
        ...(params.cronExpr !== undefined ? { cronExpr: params.cronExpr } : {}),
        timezone: params.timezone,
        ...(params.ttlSecs !== undefined ? { ttlSecs: params.ttlSecs } : {}),
      }),
    listSwarmSchedules: (workspaceId: string, tenantId?: string) =>
      ipcInvoke<SwarmSchedule[]>("list_swarm_schedules", {
        workspaceId,
        ...(tenantId ? { tenantId } : {}),
      }),
    deleteSwarmSchedule: (workspaceId: string, tenantId: string, scheduleId: string) =>
      ipcInvoke<void>("delete_swarm_schedule", { workspaceId, tenantId, scheduleId }),
  };
}
