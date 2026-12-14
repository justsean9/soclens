import { useEffect, useRef, useState } from "react";
import { soclensApi } from "../../ipc/client";
import { buildInitialSwarmDraft } from "./swarmDraftUtils";
import type {
  AiModelsCatalog,
  CallerRbacRoleInfo,
  CallerRbacRoleName,
  SwarmDraftPlan,
  SwarmEscalationRequest,
  SwarmEvidenceItem,
  SwarmKickoffContext,
  SwarmMission,
  SwarmPlanMessage,
  SwarmSchedule,
  SwarmStreamEvent,
  SwarmWorkerState,
} from "../../types";

export interface UseSwarmMissionStateParams {
  workspaceId: string;
  tenantId: string;
  callerRbac: CallerRbacRoleInfo;
  enabledIntegrations: string[];
  kickoffContext: SwarmKickoffContext | null;
  onRbacUpdated?: (next: CallerRbacRoleInfo) => void;
  announce: (msg: string) => void;
}

export function useSwarmMissionState({
  workspaceId,
  tenantId,
  callerRbac,
  enabledIntegrations,
  kickoffContext,
  onRbacUpdated,
  announce,
}: UseSwarmMissionStateParams) {
  const effectiveTenant = kickoffContext?.tenantId || tenantId || "acme-corp";
  const effectiveScopeType = kickoffContext?.scopeType ?? "channel";
  const effectiveScopeId = kickoffContext?.scopeId ?? "ch_general_hunt";

  const [modelsCatalog, setModelsCatalog] = useState<AiModelsCatalog | null>(null);
  const [draft, setDraft] = useState<SwarmDraftPlan>(() =>
    buildInitialSwarmDraft(
      kickoffContext?.initialMessage ||
        (kickoffContext?.scopeLabel
          ? `Investigate ${kickoffContext.scopeLabel}`
          : "Infrastructure-Wide AI Attack Sweep across SIEM, EDR, and OSINT"),
      enabledIntegrations,
      null,
    ),
  );
  const [planMessages, setPlanMessages] = useState<SwarmPlanMessage[]>([
    {
      role: "assistant",
      content:
        "I'm the Swarm Coordinator. Tell me what to investigate, refine worker roles or provider/model assignments below, or click Approve & Launch Swarm.",
    },
  ]);
  const [planningBusy, setPlanningBusy] = useState(false);

  const [missions, setMissions] = useState<SwarmMission[]>([]);
  const [activeMissionId, setActiveMissionId] = useState<string>("");
  const activeMissionIdRef = useRef(activeMissionId);
  activeMissionIdRef.current = activeMissionId;
  const [workers, setWorkers] = useState<SwarmWorkerState[]>([]);
  const [evidence, setEvidence] = useState<SwarmEvidenceItem[]>([]);
  const [escalations, setEscalations] = useState<SwarmEscalationRequest[]>([]);
  const [schedules, setSchedules] = useState<SwarmSchedule[]>([]);
  const [isRunning, setIsRunning] = useState(false);

  useEffect(() => {
    let cancelled = false;
    void soclensApi
      .listAiModels()
      .then((cat) => {
        if (!cancelled && cat) setModelsCatalog(cat);
      })
      .catch(() => {
        /* fallback when catalog IPC unavailable */
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function refreshAll(preferredMissionId?: string) {
    try {
      const [mList, eList, sList] = await Promise.all([
        soclensApi.listSwarmMissions(workspaceId, effectiveTenant || undefined),
        soclensApi.listSwarmEscalations(workspaceId, effectiveTenant || undefined),
        soclensApi.listSwarmSchedules(workspaceId, effectiveTenant || undefined),
      ]);
      const safeMissions = Array.isArray(mList) ? mList : [];
      setMissions(safeMissions);
      setEscalations(Array.isArray(eList) ? eList : []);
      setSchedules(Array.isArray(sList) ? sList : []);

      const targetId = preferredMissionId || activeMissionIdRef.current || safeMissions[0]?.id;
      if (targetId) {
        setActiveMissionId(targetId);
        const detail = await soclensApi.getSwarmMissionDetail(
          workspaceId,
          effectiveTenant,
          targetId,
        );
        if (detail) {
          setWorkers(detail.workers ?? []);
          setEvidence(detail.evidence ?? []);
        }
      }
    } catch (err) {
      announce(`Failed to load Swarm workspace: ${String(err)}`);
    }
  }

  useEffect(() => {
    void refreshAll();
  }, [workspaceId, effectiveTenant]);

  function handleStreamEvent(evt: SwarmStreamEvent) {
    if (evt.event === "missionStarted") {
      setIsRunning(true);
      setActiveMissionId(evt.data.missionId);
      setWorkers([]);
      setEvidence([]);
      announce(`Swarm mission started: ${evt.data.title}`);
    } else if (evt.event === "workerSpawned") {
      const d = evt.data;
      setWorkers((prev) => {
        if (prev.some((w) => w.id === d.workerId)) return prev;
        return [
          ...prev,
          {
            id: d.workerId,
            mission_id: d.missionId,
            workspace_id: workspaceId,
            tenant_id: effectiveTenant,
            role: d.role,
            name: d.name,
            provider: d.provider ?? draft.workers.find((w) => w.role === d.role)?.provider,
            model_id: d.modelId,
            status: "running",
            task_summary: `Running on ${d.modelId}`,
            output_summary: "",
            evidence: [],
            started_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ];
      });
    } else if (evt.event === "workerProgress") {
      const d = evt.data;
      setWorkers((prev) =>
        prev.map((w) =>
          w.id === d.workerId
            ? {
                ...w,
                status: d.status,
                provider: d.provider ?? w.provider,
                model_id: d.modelId ?? w.model_id,
                output_summary: d.summary,
                thinking_text: d.thinkingDelta ?? w.thinking_text,
                latency_ms: d.latencyMs ?? w.latency_ms,
                bisection_window: d.bisectionWindow ?? w.bisection_window,
              }
            : w,
        ),
      );
    } else if (evt.event === "boardPosted") {
      const evs = evt.data.event.evidence ?? [];
      if (evs.length > 0) {
        setEvidence((prev) => [...prev, ...evs]);
      }
    } else if (evt.event === "missionCompleted") {
      setIsRunning(false);
      announce(`Swarm mission ${evt.data.status}: ${evt.data.summary}`);
      void refreshAll(evt.data.missionId);
    } else if (evt.event === "missionError") {
      setIsRunning(false);
      announce(`Swarm error: ${evt.data.error}`);
    }
  }

  async function handleLaunch(planToLaunch: SwarmDraftPlan = draft) {
    try {
      setIsRunning(true);
      const mission = await soclensApi.startSwarmMission(
        {
          workspaceId,
          scopeType: effectiveScopeType,
          scopeId: effectiveScopeId,
          tenantId: effectiveTenant,
          objective: planToLaunch.objective.trim(),
          maxWorkers: planToLaunch.workers.filter((w) => w.enabled).length || 4,
          workerOverrides: planToLaunch.workers,
        },
        handleStreamEvent,
      );
      if (mission) {
        setActiveMissionId(mission.id);
      }
    } catch (err) {
      setIsRunning(false);
      announce(String(err));
    }
  }

  async function handleSendCoordinatorMessage(text: string, overrideDraft?: SwarmDraftPlan) {
    const userMsg: SwarmPlanMessage = {
      role: "user",
      content: text,
      timestamp: new Date().toISOString(),
    };
    const nextHistory = [...planMessages, userMsg];
    setPlanMessages(nextHistory);

    if (isRunning && activeMissionId) {
      try {
        await soclensApi.steerSwarmWorker(
          workspaceId,
          effectiveTenant,
          activeMissionId,
          "coordinator",
          text,
        );
        setPlanMessages((prev) => [
          ...prev,
          { role: "assistant", content: `Steering active mission: "${text}"` },
        ]);
        announce("Steered active Swarm mission.");
      } catch (err) {
        announce(String(err));
      }
      return;
    }

    setPlanningBusy(true);
    try {
      const resp = await soclensApi.planSwarmMission(
        workspaceId,
        effectiveTenant,
        effectiveScopeType,
        effectiveScopeId,
        nextHistory,
        overrideDraft ?? draft,
      );
      if (resp?.draft) setDraft(resp.draft);
      if (resp?.reply) {
        setPlanMessages((prev) => [...prev, { role: "assistant", content: resp.reply }]);
      }
      if (resp?.should_launch && resp.draft) {
        await handleLaunch(resp.draft);
      }
    } catch (err) {
      setPlanMessages((prev) => [
        ...prev,
        { role: "assistant", content: `Planner error: ${String(err)}` },
      ]);
      announce(String(err));
    } finally {
      setPlanningBusy(false);
    }
  }

  const lastKickoffKeyRef = useRef<string>("");
  useEffect(() => {
    if (!kickoffContext) return;
    const key = `${kickoffContext.scopeType}:${kickoffContext.scopeId}:${kickoffContext.initialMessage ?? ""}`;
    if (lastKickoffKeyRef.current === key) return;
    lastKickoffKeyRef.current = key;

    const initialObj =
      kickoffContext.initialMessage ||
      (kickoffContext.scopeLabel
        ? `Investigate ${kickoffContext.scopeLabel}`
        : draft.objective);
    const seededDraft = buildInitialSwarmDraft(initialObj, enabledIntegrations, modelsCatalog);
    setDraft(seededDraft);

    if (kickoffContext.initialMessage && callerRbac.canLaunchSwarm) {
      void handleSendCoordinatorMessage(kickoffContext.initialMessage, seededDraft);
    }
  }, [kickoffContext]);

  async function handleStop(missionId = activeMissionId) {
    if (!missionId) return;
    try {
      await soclensApi.stopSwarmMission(workspaceId, effectiveTenant, missionId);
      setIsRunning(false);
      announce("Swarm mission stopped.");
      await refreshAll();
    } catch (err) {
      announce(String(err));
    }
  }

  async function handleSteer(missionId: string, workerRole: string, instruction: string) {
    await soclensApi.steerSwarmWorker(
      workspaceId,
      effectiveTenant,
      missionId,
      workerRole,
      instruction,
    );
    announce(`Steered @${workerRole}`);
  }

  async function handleSubmitEscalation(scopeType: string, scopeId: string, reason: string) {
    const req = await soclensApi.requestTier2SwarmEscalation(workspaceId, scopeType, scopeId, reason);
    setEscalations((prev) => [req, ...prev]);
    announce("Tier-2 Swarm escalation request submitted.");
  }

  async function handleRoleSwitch(role: CallerRbacRoleName) {
    const next = await soclensApi.setDevPreviewRbacRole(role);
    onRbacUpdated?.(next);
    announce(`Dev-preview RBAC role switched to ${role}`);
  }

  return {
    effectiveTenant,
    effectiveScopeType,
    effectiveScopeId,
    modelsCatalog,
    draft,
    setDraft,
    planMessages,
    planningBusy,
    missions,
    activeMissionId,
    workers,
    evidence,
    escalations,
    schedules,
    setSchedules,
    isRunning,
    handleLaunch,
    handleSendCoordinatorMessage,
    handleStop,
    handleSteer,
    handleSubmitEscalation,
    handleRoleSwitch,
  };
}
