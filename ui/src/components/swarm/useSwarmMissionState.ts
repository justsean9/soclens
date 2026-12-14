import { useEffect, useRef, useState } from "react";
import { soclensApi } from "../../ipc/client";
import {
  buildInitialSwarmDraft,
  getDraftWorkers,
  reconcileDraftWithAccessibleModels,
} from "./swarmDraftUtils";
import type {
  AccessibleSwarmModelsReport,
  CallerRbacRoleInfo,
  CallerRbacRoleName,
  SwarmDraftPlan,
  SwarmEscalationRequest,
  SwarmEvidenceItem,
  SwarmKickoffContext,
  SwarmMission,
  SwarmMissionDetail,
  SwarmPlanMessage,
  SwarmPlanResponse,
  SwarmSchedule,
  SwarmStreamEvent,
  SwarmWorkerAssignment,
  SwarmWorkerState,
} from "../../types";

const INITIAL_COORDINATOR_MESSAGE: SwarmPlanMessage = {
  role: "assistant",
  content:
    "I'm the Swarm Coordinator. Tell me what you want to investigate — I'll draft a plan using your enabled integrations and accessible models, run the Swarm once you approve, and report the verified findings right here.",
};

function toConciseStatus(text: string, maxLen = 110): string {
  const cleaned = text
    .replace(/^[#*\s`>-]+/gm, "")
    .replace(/[*`]+/g, "")
    .replace(/\s+/g, " ")
    .trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, Math.max(0, maxLen - 1)).trimEnd()}…`;
}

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

  const [accessibleModels, setAccessibleModels] = useState<AccessibleSwarmModelsReport | null>(null);
  const [modelsLoading, setModelsLoading] = useState<boolean>(true);
  const [draft, setDraft] = useState<SwarmDraftPlan | null>(() =>
    kickoffContext?.scopeLabel && !kickoffContext?.initialMessage
      ? buildInitialSwarmDraft(`Investigate ${kickoffContext.scopeLabel}`, enabledIntegrations, null)
      : null,
  );
  const draftRef = useRef<SwarmDraftPlan | null>(draft);
  draftRef.current = draft;
  const [planCollapsed, setPlanCollapsed] = useState(false);
  const [planLaunched, setPlanLaunched] = useState(false);
  const [planMessages, setPlanMessages] = useState<SwarmPlanMessage[]>([INITIAL_COORDINATOR_MESSAGE]);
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

  async function loadAccessibleModels(forceRefresh = false) {
    setModelsLoading(true);
    try {
      const report = await soclensApi.listSwarmAccessibleModels(forceRefresh);
      if (report) {
        setAccessibleModels(report);
        setDraft((prev) => (prev ? reconcileDraftWithAccessibleModels(prev, report) : null));
        if (forceRefresh) {
          announce(`Refreshed accessible Swarm models (${report.models.length} available).`);
        }
      }
    } catch (err) {
      const fallback: AccessibleSwarmModelsReport = {
        models: [],
        configured_providers: [],
        probed: true,
        default_provider: "",
        default_model: "",
        warnings: [String(err)],
      };
      setAccessibleModels(fallback);
      setDraft((prev) => (prev ? reconcileDraftWithAccessibleModels(prev, fallback) : null));
    } finally {
      setModelsLoading(false);
    }
  }

  useEffect(() => {
    void loadAccessibleModels(false);
  }, []);

  async function refreshAll(preferredMissionId?: string): Promise<SwarmMissionDetail | null> {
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
          return detail;
        }
      }
      return null;
    } catch (err) {
      announce(`Failed to load Swarm workspace: ${toConciseStatus(String(err), 100)}`);
      return null;
    }
  }

  useEffect(() => {
    void refreshAll();
  }, [workspaceId, effectiveTenant]);

  function handleStreamEvent(evt: SwarmStreamEvent) {
    if (evt.event === "missionStarted") {
      setIsRunning(true);
      setPlanCollapsed(true);
      setPlanLaunched(true);
      setActiveMissionId(evt.data.missionId);
      setWorkers([]);
      setEvidence([]);
      setPlanMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          content: `Launching Investigation Swarm: **${evt.data.title}**...`,
          timestamp: new Date().toISOString(),
        },
      ]);
      announce(`Swarm mission started: ${toConciseStatus(evt.data.title, 80)}`);
    } else if (evt.event === "workerSpawned") {
      const d = evt.data;
      const curDraft = draftRef.current;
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
            provider: d.provider ?? (curDraft ? getDraftWorkers(curDraft).find((w) => w.role === d.role)?.provider : undefined),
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
      const report =
        evt.data.summary?.trim() ||
        "Swarm mission completed. Inspect the Live Board and Evidence Ledger for full worker details.";
      setPlanMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          content: report,
          timestamp: new Date().toISOString(),
        },
      ]);
      announce(`Swarm mission ${evt.data.status}. Final verdict posted in @coordinator chat.`);
      void refreshAll(evt.data.missionId);
    } else if (evt.event === "missionError") {
      setIsRunning(false);
      setPlanMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          content: `**Swarm mission error:** ${evt.data.error}`,
          timestamp: new Date().toISOString(),
        },
      ]);
      announce(`Swarm error: ${toConciseStatus(evt.data.error, 100)}`);
    }
  }

  async function handleLaunch(planToLaunch: SwarmDraftPlan | null = draft) {
    if (!planToLaunch) return;
    try {
      setIsRunning(true);
      setPlanCollapsed(true);
      setPlanLaunched(true);
      const workersList = getDraftWorkers(planToLaunch);
      const overrides: SwarmWorkerAssignment[] = [
        ...(planToLaunch.coordinator_model
          ? [
              {
                role: "coordinator" as const,
                name: "@coordinator",
                provider: planToLaunch.coordinator_provider || undefined,
                model_id: planToLaunch.coordinator_model,
                enabled: true,
              },
            ]
          : []),
        ...workersList,
      ];
      const mission = await soclensApi.startSwarmMission(
        {
          workspaceId,
          scopeType: effectiveScopeType,
          scopeId: effectiveScopeId,
          tenantId: effectiveTenant,
          objective: planToLaunch.objective.trim(),
          maxWorkers: workersList.filter((w) => w.enabled).length || 4,
          workerOverrides: overrides,
        },
        handleStreamEvent,
      );
      if (mission) {
        setActiveMissionId(mission.id);
      }
    } catch (err) {
      setIsRunning(false);
      setPlanCollapsed(false);
      setPlanLaunched(false);
      setPlanMessages((prev) => [
        ...prev,
        { role: "assistant", content: `**Launch failed:** ${String(err)}` },
      ]);
      announce(toConciseStatus(String(err), 120));
    }
  }

  async function handleSendCoordinatorMessage(text: string, overrideDraft?: SwarmDraftPlan | null) {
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
        announce(toConciseStatus(String(err), 120));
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
        overrideDraft !== undefined ? overrideDraft : draft,
      );
      let nextDraft: SwarmDraftPlan | null = null;
      let replyText = "";
      let shouldLaunch = false;

      if (resp && "draft" in resp && resp.draft) {
        const wrapped = resp as SwarmPlanResponse;
        nextDraft = wrapped.draft ?? null;
        replyText = wrapped.reply ?? wrapped.assistant_reply ?? nextDraft?.assistant_reply ?? "";
        shouldLaunch = Boolean(wrapped.should_launch);
      } else if (resp && "objective" in resp) {
        const canonical = resp as SwarmDraftPlan;
        nextDraft = canonical;
        replyText = canonical.assistant_reply ?? "";
        shouldLaunch = Boolean(canonical.ready_to_launch);
      }

      if (nextDraft) {
        if (nextDraft.propose_plan !== false) {
          const reconciled = reconcileDraftWithAccessibleModels(nextDraft, accessibleModels);
          setDraft(reconciled);
          setPlanCollapsed(false);
          setPlanLaunched(false);
          if (replyText) {
            setPlanMessages((prev) => [...prev, { role: "assistant", content: replyText }]);
          }
          if (shouldLaunch) {
            await handleLaunch(reconciled);
          }
        } else if (replyText) {
          setPlanMessages((prev) => [...prev, { role: "assistant", content: replyText }]);
        }
      } else if (replyText) {
        setPlanMessages((prev) => [...prev, { role: "assistant", content: replyText }]);
      }
    } catch (err) {
      setPlanMessages((prev) => [
        ...prev,
        { role: "assistant", content: `Planner error: ${String(err)}` },
      ]);
      announce(toConciseStatus(String(err), 120));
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

    if (kickoffContext.initialMessage && callerRbac.canLaunchSwarm) {
      void handleSendCoordinatorMessage(kickoffContext.initialMessage, null);
    } else if (kickoffContext.scopeLabel) {
      const seededDraft = buildInitialSwarmDraft(
        `Investigate ${kickoffContext.scopeLabel}`,
        enabledIntegrations,
        accessibleModels,
      );
      setDraft(seededDraft);
      setPlanCollapsed(false);
      setPlanLaunched(false);
    }
  }, [kickoffContext]);

  async function handleStop(missionId = activeMissionId) {
    if (!missionId) return;
    try {
      await soclensApi.stopSwarmMission(workspaceId, effectiveTenant, missionId);
      setIsRunning(false);
      setPlanMessages((prev) => [
        ...prev,
        { role: "assistant", content: "Swarm mission stopped by analyst." },
      ]);
      announce("Swarm mission stopped.");
      await refreshAll();
    } catch (err) {
      announce(toConciseStatus(String(err), 120));
    }
  }

  function handleDismissDraft() {
    setDraft(null);
    setPlanCollapsed(false);
    setPlanLaunched(false);
  }

  function handleResetConversation() {
    setDraft(null);
    setPlanCollapsed(false);
    setPlanLaunched(false);
    setPlanMessages([INITIAL_COORDINATOR_MESSAGE]);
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

  async function handleSelectMission(missionId: string) {
    if (!missionId) return;
    const detail = await refreshAll(missionId);
    if (!detail) return;
    const verification = [...(detail.events ?? [])]
      .reverse()
      .find((e) => e.event_kind === "verification");
    const workerLines = (detail.workers ?? [])
      .filter((w) => w.output_summary.trim())
      .map((w) => `**${w.name}**: ${w.output_summary.trim()}`)
      .join("\n\n");
    const summaryContent =
      verification?.content?.trim() ||
      workerLines ||
      `Mission **${detail.mission.title}** (${detail.mission.status}).`;

    setDraft(null);
    setPlanCollapsed(false);
    setPlanLaunched(false);
    setPlanMessages([
      {
        role: "user",
        content: detail.mission.objective || detail.mission.title,
        timestamp: detail.mission.created_at,
      },
      {
        role: "assistant",
        content: summaryContent,
        timestamp: detail.mission.completed_at ?? detail.mission.updated_at,
      },
    ]);
  }

  return {
    effectiveTenant,
    effectiveScopeType,
    effectiveScopeId,
    accessibleModels,
    modelsLoading,
    handleRefreshAccessibleModels: () => loadAccessibleModels(true),
    draft,
    setDraft,
    planCollapsed,
    setPlanCollapsed,
    planLaunched,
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
    handleDismissDraft,
    handleResetConversation,
    handleSelectMission,
    handleSendCoordinatorMessage,
    handleStop,
    handleSteer,
    handleSubmitEscalation,
    handleRoleSwitch,
  };
}
