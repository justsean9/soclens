import { Channel, invoke } from "@tauri-apps/api/core";
import type {
  BenchmarkReport,
  CallerRbacRoleInfo,
  CallerRbacRoleName,
  SwarmEscalationRequest,
  SwarmMission,
  SwarmMissionDetail,
  SwarmSchedule,
  SwarmStreamEvent,
} from "../types";

export interface DevPreviewSwarmBridge {
  startWithChannel: (
    args: Record<string, unknown>,
    onEvent?: (evt: SwarmStreamEvent) => void,
  ) => SwarmMission;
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
    setDevPreviewRbacRole: (role: CallerRbacRoleName) => {
      if (isLiveTauriRuntime()) {
        throw new Error("Dev preview RBAC switcher is disabled in live Tauri runtime.");
      }
      return ipcInvoke<CallerRbacRoleInfo>("set_dev_preview_rbac_role", { role });
    },
    listSwarmMissions: (workspaceId: string, tenantId?: string) =>
      ipcInvoke<SwarmMission[]>("list_swarm_missions", {
        workspaceId,
        ...(tenantId ? { tenantId } : {}),
      }),
    getSwarmMissionDetail: (missionId: string) =>
      ipcInvoke<SwarmMissionDetail>("get_swarm_mission_detail", { missionId }),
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
    listSwarmEscalations: (workspaceId: string) =>
      ipcInvoke<SwarmEscalationRequest[]>("list_swarm_escalations", { workspaceId }),
    startSwarmMission: async (
      params: {
        workspaceId: string;
        scopeType: string;
        scopeId: string;
        tenantId: string;
        objective: string;
        maxWorkers?: number;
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
            tenantId: params.tenantId,
            objective: params.objective,
            ...(params.maxWorkers !== undefined ? { maxWorkers: params.maxWorkers } : {}),
          },
          (evt) => channel.onmessage(evt),
        );
      }
      return invoke<SwarmMission>("start_swarm_mission", {
        workspaceId: params.workspaceId,
        scopeType: params.scopeType,
        scopeId: params.scopeId,
        tenantId: params.tenantId,
        objective: params.objective,
        ...(params.maxWorkers !== undefined ? { maxWorkers: params.maxWorkers } : {}),
        onEvent: channel,
      });
    },
    steerSwarmWorker: (missionId: string, workerRole: string, instruction: string) =>
      ipcInvoke<void>("steer_swarm_worker", { missionId, workerRole, instruction }),
    stopSwarmMission: (missionId: string) =>
      ipcInvoke<void>("stop_swarm_mission", { missionId }),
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
    listSwarmSchedules: (workspaceId: string) =>
      ipcInvoke<SwarmSchedule[]>("list_swarm_schedules", { workspaceId }),
    deleteSwarmSchedule: (scheduleId: string) =>
      ipcInvoke<void>("delete_swarm_schedule", { scheduleId }),
    runLocalModelBenchmark: (modelId?: string) =>
      ipcInvoke<BenchmarkReport>("run_local_model_benchmark", modelId ? { modelId } : {}),
  };
}
