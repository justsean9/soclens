import { useEffect, useRef, useState } from "react";
import { soclensApi } from "../../ipc/client";
import { maskOptimisticPrompt } from "../../lib/promptRedaction";
import {
  buildInitialSwarmDraft,
  getDraftWorkers,
  reconcileDraftWithAccessibleModels,
} from "./swarmDraftUtils";
import {
  createEmptySession,
  dedupeAppendEvent,
  dedupeAppendEvidence,
  hydrateMessagesFromDetail,
  INITIAL_COORDINATOR_MESSAGE,
  toConciseStatus,
  type SwarmMissionSession,
} from "./swarmSessionUtils";
import type {
  AccessibleSwarmModelsReport,
  CallerRbacRoleInfo,
  CallerRbacRoleName,
  SwarmBoardEvent,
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
  const effectiveSubId = kickoffContext?.subId;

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
  const creatingNewRef = useRef(false);
  const sessionsRef = useRef<Map<string, SwarmMissionSession>>(new Map());
  const [workers, setWorkers] = useState<SwarmWorkerState[]>([]);
  const [events, setEvents] = useState<SwarmBoardEvent[]>([]);
  const [evidence, setEvidence] = useState<SwarmEvidenceItem[]>([]);
  const [escalations, setEscalations] = useState<SwarmEscalationRequest[]>([]);
  const [schedules, setSchedules] = useState<SwarmSchedule[]>([]);
  const [runningMissionIds, setRunningMissionIds] = useState<string[]>([]);
  const isRunning = activeMissionId ? runningMissionIds.includes(activeMissionId) : false;

  function syncVisibleFromSession(session: SwarmMissionSession) {
    setPlanMessages(session.planMessages);
    setWorkers(session.workers);
    setEvents(session.events);
    setEvidence(session.evidence);
  }

  function updateSession(
    missionId: string,
    updater: (prev: SwarmMissionSession) => SwarmMissionSession,
  ) {
    const prev = sessionsRef.current.get(missionId) ?? createEmptySession();
    const next = updater(prev);
    sessionsRef.current.set(missionId, next);
    if (activeMissionIdRef.current === missionId) {
      syncVisibleFromSession(next);
    }
  }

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

  async function refreshAll(
    preferredMissionId?: string,
    opts?: { skipAutoSelect?: boolean },
  ): Promise<SwarmMissionDetail | null> {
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

      if (opts?.skipAutoSelect || (creatingNewRef.current && !preferredMissionId)) {
        return null;
      }

      const targetId = preferredMissionId ?? (activeMissionIdRef.current || safeMissions[0]?.id);
      if (targetId) {
        setActiveMissionId(targetId);
        activeMissionIdRef.current = targetId;
        const detail = await soclensApi.getSwarmMissionDetail(
          workspaceId,
          effectiveTenant,
          targetId,
        );
        if (detail) {
          const existing = sessionsRef.current.get(targetId);
          const session: SwarmMissionSession = {
            planMessages:
              existing && existing.planMessages.length > 1
                ? existing.planMessages
                : hydrateMessagesFromDetail(detail),
            workers: detail.workers ?? [],
            events: detail.events ?? [],
            evidence: detail.evidence ?? [],
          };
          sessionsRef.current.set(targetId, session);
          if (activeMissionIdRef.current === targetId) {
            syncVisibleFromSession(session);
          }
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
    sessionsRef.current.clear();
    creatingNewRef.current = false;
    setActiveMissionId("");
    activeMissionIdRef.current = "";
    setDraft(null);
    setPlanCollapsed(false);
    setPlanLaunched(false);
    setWorkers([]);
    setEvents([]);
    setEvidence([]);
    setPlanMessages([INITIAL_COORDINATOR_MESSAGE]);
    void refreshAll();
  }, [workspaceId, effectiveTenant]);

  function handleStreamEvent(evt: SwarmStreamEvent) {
    const mid = evt.data.missionId;
    if (evt.event === "missionStarted") {
      creatingNewRef.current = false;
      setRunningMissionIds((prev) => (prev.includes(mid) ? prev : [...prev, mid]));
      setActiveMissionId(mid);
      activeMissionIdRef.current = mid;
      setPlanCollapsed(true);
      setPlanLaunched(true);
      const nowIso = new Date().toISOString();
      setMissions((prev) => {
        if (prev.some((m) => m.id === mid)) {
          return prev.map((m) => (m.id === mid ? { ...m, status: "running" } : m));
        }
        return [
          {
            id: mid,
            workspace_id: workspaceId,
            tenant_id: effectiveTenant,
            scope_type: effectiveScopeType,
            scope_id: effectiveScopeId,
            sub_id: effectiveSubId || "default",
            title: evt.data.title,
            objective: draftRef.current?.objective || evt.data.title,
            status: "running",
            coordinator_model: evt.data.coordinatorModel,
            created_by: callerRbac.analystId || "analyst",
            created_at: nowIso,
            updated_at: nowIso,
          },
          ...prev,
        ];
      });
      const seededSession: SwarmMissionSession = {
        planMessages: [
          ...planMessages,
          {
            role: "assistant",
            content: `Launching Investigation Swarm: **${evt.data.title}**...`,
            timestamp: nowIso,
          },
        ],
        workers: [],
        events: [],
        evidence: [],
      };
      sessionsRef.current.set(mid, seededSession);
      syncVisibleFromSession(seededSession);
      announce(`Swarm mission started: ${toConciseStatus(evt.data.title, 80)}`);
    } else if (evt.event === "workerSpawned") {
      const d = evt.data;
      const curDraft = draftRef.current;
      updateSession(mid, (prev) => {
        if (prev.workers.some((w) => w.id === d.workerId)) return prev;
        return {
          ...prev,
          workers: [
            ...prev.workers,
            {
              id: d.workerId,
              mission_id: mid,
              workspace_id: workspaceId,
              tenant_id: effectiveTenant,
              role: d.role,
              name: d.name,
              provider:
                d.provider ??
                (curDraft ? getDraftWorkers(curDraft).find((w) => w.role === d.role)?.provider : undefined),
              model_id: d.modelId,
              status: "running",
              task_summary: `Running on ${d.modelId}`,
              output_summary: "",
              evidence: [],
              started_at: new Date().toISOString(),
              updated_at: new Date().toISOString(),
            },
          ],
        };
      });
    } else if (evt.event === "workerProgress") {
      const d = evt.data;
      updateSession(mid, (prev) => ({
        ...prev,
        workers: prev.workers.map((w) =>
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
      }));
    } else if (evt.event === "boardPosted") {
      const boardEvt = evt.data.event;
      const evs = boardEvt.evidence ?? [];
      updateSession(mid, (prev) => ({
        ...prev,
        events: dedupeAppendEvent(prev.events, boardEvt),
        evidence: dedupeAppendEvidence(prev.evidence, evs),
      }));
    } else if (evt.event === "missionCompleted") {
      setRunningMissionIds((prev) => prev.filter((id) => id !== mid));
      setMissions((prev) =>
        prev.map((m) => (m.id === mid ? { ...m, status: evt.data.status } : m)),
      );
      const report =
        evt.data.summary?.trim() ||
        "Swarm mission completed. Inspect the Board and Evidence Ledger for full worker details.";
      updateSession(mid, (prev) => ({
        ...prev,
        planMessages: [
          ...prev.planMessages,
          { role: "assistant", content: report, timestamp: new Date().toISOString() },
        ],
      }));
      announce(`Swarm mission ${evt.data.status}. Final verdict posted in @coordinator chat.`);
      void refreshAll(mid, { skipAutoSelect: activeMissionIdRef.current !== mid });
    } else if (evt.event === "missionError") {
      setRunningMissionIds((prev) => prev.filter((id) => id !== mid));
      setMissions((prev) => prev.map((m) => (m.id === mid ? { ...m, status: "error" } : m)));
      updateSession(mid, (prev) => ({
        ...prev,
        planMessages: [
          ...prev.planMessages,
          {
            role: "assistant",
            content: `**Swarm mission error:** ${evt.data.error}`,
            timestamp: new Date().toISOString(),
          },
        ],
      }));
      announce(`Swarm error: ${toConciseStatus(evt.data.error, 100)}`);
    }
  }

  async function handleLaunch(planToLaunch: SwarmDraftPlan | null = draft) {
    if (!planToLaunch) return;
    let launchedMissionId = "";
    try {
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
          ...(effectiveSubId ? { subId: effectiveSubId } : {}),
          tenantId: effectiveTenant,
          objective: planToLaunch.objective.trim(),
          maxWorkers: workersList.filter((w) => w.enabled).length || 4,
          workerOverrides: overrides,
        },
        handleStreamEvent,
      );
      if (mission) {
        launchedMissionId = mission.id;
        creatingNewRef.current = false;
        setActiveMissionId(mission.id);
        activeMissionIdRef.current = mission.id;
      }
    } catch (err) {
      if (launchedMissionId) {
        setRunningMissionIds((prev) => prev.filter((id) => id !== launchedMissionId));
      }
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
    const safeText = maskOptimisticPrompt(text);
    const userMsg: SwarmPlanMessage = {
      role: "user",
      content: safeText,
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
          safeText,
        );
        setPlanMessages((prev) => [
          ...prev,
          { role: "assistant", content: `Steering active mission: "${safeText}"` },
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
        effectiveSubId,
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
    const key = `${kickoffContext.scopeType}:${kickoffContext.scopeId}:${kickoffContext.subId ?? "default"}:${kickoffContext.initialMessage ?? ""}`;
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
      setRunningMissionIds((prev) => prev.filter((id) => id !== missionId));
      setMissions((prev) => prev.map((m) => (m.id === missionId ? { ...m, status: "stopped" } : m)));
      updateSession(missionId, (prev) => ({
        ...prev,
        planMessages: [
          ...prev.planMessages,
          { role: "assistant", content: "Swarm mission stopped by analyst." },
        ],
      }));
      announce("Swarm mission stopped.");
      await refreshAll(missionId, { skipAutoSelect: activeMissionIdRef.current !== missionId });
    } catch (err) {
      announce(toConciseStatus(String(err), 120));
    }
  }

  function handleDismissDraft() {
    setDraft(null);
    setPlanCollapsed(false);
    setPlanLaunched(false);
  }

  function handleStartNewSwarm() {
    creatingNewRef.current = true;
    setActiveMissionId("");
    activeMissionIdRef.current = "";
    setDraft(null);
    setPlanCollapsed(false);
    setPlanLaunched(false);
    setWorkers([]);
    setEvents([]);
    setEvidence([]);
    setPlanMessages([INITIAL_COORDINATOR_MESSAGE]);
  }

  async function handleSteer(missionId: string, workerRole: string, instruction: string) {
    const safeInstruction = maskOptimisticPrompt(instruction);
    await soclensApi.steerSwarmWorker(
      workspaceId,
      effectiveTenant,
      missionId,
      workerRole,
      safeInstruction,
    );
    const steerEvt: SwarmBoardEvent = {
      id: `steer_${Date.now()}`,
      mission_id: missionId,
      workspace_id: workspaceId,
      tenant_id: effectiveTenant,
      author: callerRbac.analystId || "analyst",
      role: workerRole as SwarmWorkerState["role"],
      event_kind: "steer",
      content: safeInstruction,
      evidence: [],
      created_at: new Date().toISOString(),
    };
    updateSession(missionId, (prev) => ({
      ...prev,
      events: dedupeAppendEvent(prev.events, steerEvt),
    }));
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
    creatingNewRef.current = false;
    setActiveMissionId(missionId);
    activeMissionIdRef.current = missionId;
    setDraft(null);
    setPlanCollapsed(false);
    setPlanLaunched(false);

    const cached = sessionsRef.current.get(missionId);
    if (cached) {
      syncVisibleFromSession(cached);
    }
    if (!runningMissionIds.includes(missionId)) {
      await refreshAll(missionId);
    }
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
    runningMissionIds,
    workers,
    events,
    evidence,
    escalations,
    schedules,
    setSchedules,
    isRunning,
    handleLaunch,
    handleDismissDraft,
    handleStartNewSwarm,
    handleResetConversation: handleStartNewSwarm,
    handleSelectMission,
    handleSendCoordinatorMessage,
    handleStop,
    handleSteer,
    handleSubmitEscalation,
    handleRoleSwitch,
  };
}
