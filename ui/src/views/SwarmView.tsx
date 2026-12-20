import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Badge } from "../components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../components/ui/tabs";
import { SwarmArtifactDrawer } from "../components/swarm/SwarmArtifactDrawer";
import { SwarmCoordinatorChat } from "../components/swarm/SwarmCoordinatorChat";
import { SwarmEvidenceLedger } from "../components/swarm/SwarmEvidenceLedger";
import { SwarmHandoffBar } from "../components/swarm/SwarmHandoffBar";
import { SwarmHypothesisDagPanel } from "../components/swarm/SwarmHypothesisDagPanel";
import { SwarmLiveBoard } from "../components/swarm/SwarmLiveBoard";
import { SwarmMissionRail } from "../components/swarm/SwarmMissionRail";
import { SwarmSchedulerPanel } from "../components/swarm/SwarmSchedulerPanel";
import { SwarmTier1GateCard } from "../components/swarm/SwarmTier1GateCard";
import { SwarmTopbarPortal } from "../components/swarm/SwarmTopbarPortal";
import { SwarmWorkerGrid } from "../components/swarm/SwarmWorkerGrid";
import { useSwarmMissionState } from "../components/swarm/useSwarmMissionState";
import { isLiveTauriRuntime, soclensApi } from "../ipc/client";
import type {
  CallerRbacRoleInfo,
  ChatMessage,
  LearningProposalCard,
  SwarmCloseoutHandoff,
  SwarmKickoffContext,
  SwarmMission,
} from "../types";

export interface SwarmViewProps {
  workspaceId: string;
  tenantId: string;
  analystId: string;
  callerRbac: CallerRbacRoleInfo;
  killSwitchEngaged: boolean;
  enabledIntegrations: string[];
  kickoffContext?: SwarmKickoffContext | null;
  requestedMissionId?: string | null;
  requestedMissionRevision?: number;
  onRbacUpdated?: (next: CallerRbacRoleInfo) => void;
  onOpenSettings?: () => void;
  onStatus?: (msg: string) => void;
  onCloseoutReady?: (handoff: SwarmCloseoutHandoff, mission: SwarmMission) => void;
  onSendToSigmaStudio?: (sigmaRules: string[], mission: SwarmMission) => void;
  onPostedToChat?: (message: ChatMessage, mission: SwarmMission) => void;
  onLearningProposed?: (card: LearningProposalCard, mission: SwarmMission) => void;
  onLearningCommitted?: (count: number, status: "approved" | "pending") => void;
}

export function SwarmView({
  workspaceId,
  tenantId,
  analystId,
  callerRbac,
  killSwitchEngaged,
  enabledIntegrations,
  kickoffContext = null,
  requestedMissionId = null,
  requestedMissionRevision = 0,
  onRbacUpdated,
  onOpenSettings,
  onStatus,
  onCloseoutReady,
  onSendToSigmaStudio,
  onPostedToChat,
  onLearningProposed,
  onLearningCommitted,
}: SwarmViewProps) {
  // Pre-mounted aria-live="polite" status region with alternating NBSP suffix
  const [liveStatus, setLiveStatus] = useState("");
  const nbspToggleRef = useRef(false);
  function announce(msg: string) {
    nbspToggleRef.current = !nbspToggleRef.current;
    setLiveStatus(nbspToggleRef.current ? `${msg}\u00A0` : msg);
    onStatus?.(msg);
  }

  const swarm = useSwarmMissionState({
    workspaceId,
    tenantId,
    callerRbac,
    enabledIntegrations,
    kickoffContext,
    requestedMissionId,
    requestedMissionRevision,
    onRbacUpdated,
    announce,
  });

  const [sidebarSlot, setSidebarSlot] = useState<HTMLElement | null>(() =>
    typeof document !== "undefined" ? document.getElementById("sidebar-view-slot") : null,
  );
  useLayoutEffect(() => {
    if (typeof document !== "undefined") {
      setSidebarSlot(document.getElementById("sidebar-view-slot"));
    }
  }, []);

  const [openArtifactId, setOpenArtifactId] = useState<string | null>(null);
  const [splitPct, setSplitPct] = useState<number>(40);
  const splitContainerRef = useRef<HTMLDivElement | null>(null);
  const dragCleanupRef = useRef<(() => void) | null>(null);

  useEffect(() => () => {
    dragCleanupRef.current?.();
    dragCleanupRef.current = null;
  }, []);

  function clampSplit(pct: number): number {
    return Math.min(56, Math.max(28, Math.round(pct)));
  }

  function startSplitResize(e: React.PointerEvent<HTMLDivElement>) {
    e.preventDefault();
    dragCleanupRef.current?.();
    const container = splitContainerRef.current;
    if (!container) return;
    const onMove = (ev: PointerEvent) => {
      const rect = container.getBoundingClientRect();
      if (rect.width <= 0) return;
      const pct = ((ev.clientX - rect.left) / rect.width) * 100;
      setSplitPct(clampSplit(pct));
    };
    const cleanup = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", cleanup);
      window.removeEventListener("pointercancel", cleanup);
      dragCleanupRef.current = null;
    };
    dragCleanupRef.current = cleanup;
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", cleanup);
    window.addEventListener("pointercancel", cleanup);
  }

  const devPreview = !isLiveTauriRuntime();
  const isE2eCapture =
    typeof document !== "undefined" &&
    (document.documentElement.dataset.e2eCapture === "true" ||
      (typeof window !== "undefined" &&
        ["1", "true"].includes(
          new URLSearchParams(window.location.search).get("e2e")?.toLowerCase() ?? "",
        )));
  const [railOpen, setRailOpen] = useState(true);
  const activeMission = useMemo(
    () => swarm.missions.find((m) => m.id === swarm.activeMissionId) ?? null,
    [swarm.missions, swarm.activeMissionId],
  );
  const boardCount =
    swarm.events.length > 0
      ? swarm.events.length
      : swarm.workers.filter((w) => w.output_summary.trim().length > 0).length;

  return (
    <div
      className="swarm-container flex h-full flex-col gap-2.5 overflow-y-auto bg-[var(--elev-shell)] p-2.5 lg:overflow-hidden"
      data-testid="swarm-view"
    >
      {/* Pre-mounted live status region */}
      <div role="status" aria-live="polite" className="sr-only">
        {liveStatus}
      </div>

      <SwarmTopbarPortal
        callerRbac={callerRbac}
        activeMission={activeMission}
        kickoffContext={kickoffContext}
        isRunning={swarm.isRunning}
        runningCount={swarm.runningMissionIds.length}
        railOpen={railOpen}
        hasSidebarSlot={Boolean(sidebarSlot)}
        devPreview={devPreview}
        isE2eCapture={isE2eCapture}
        onToggleRail={() => setRailOpen((o) => !o)}
        onNewSwarm={swarm.handleStartNewSwarm}
        onResume={() => void swarm.handleResume()}
        onStop={() => void swarm.handleStop()}
        onRoleSwitch={(r) => void swarm.handleRoleSwitch(r)}
      />

      {sidebarSlot
        ? createPortal(
            <div className="flex min-h-0 flex-1 flex-col overflow-hidden p-2">
              <SwarmMissionRail
                missions={swarm.missions}
                activeMissionId={swarm.activeMissionId}
                runningMissionIds={swarm.runningMissionIds}
                canLaunchSwarm={callerRbac.canLaunchSwarm}
                onSelectMission={(id) => void swarm.handleSelectMission(id)}
                onNewSwarm={swarm.handleStartNewSwarm}
              />
            </div>,
            sidebarSlot,
          )
        : null}

      <div
        ref={splitContainerRef}
        data-testid="swarm-floating-split"
        style={
          {
            gap: "10px",
            "--swarm-split-pct": `${splitPct}%`,
          } as React.CSSProperties
        }
        className="relative flex min-h-0 flex-1 flex-col lg:flex-row lg:overflow-hidden"
      >
        {!sidebarSlot && railOpen && (
          <aside className="min-h-0 shrink-0 lg:w-56">
            <SwarmMissionRail
              missions={swarm.missions}
              activeMissionId={swarm.activeMissionId}
              runningMissionIds={swarm.runningMissionIds}
              canLaunchSwarm={callerRbac.canLaunchSwarm}
              onSelectMission={(id) => void swarm.handleSelectMission(id)}
              onNewSwarm={swarm.handleStartNewSwarm}
            />
          </aside>
        )}

        <div
          data-testid="swarm-sheet-left"
          data-elevation="1"
          style={{
            background: "var(--elev-sheet)",
            boxShadow: "var(--elev-sheet-shadow)",
          }}
          className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden rounded-xl border border-[var(--border-hairline)] lg:flex-none lg:w-[calc(var(--swarm-split-pct)-5px)]"
        >
          {!callerRbac.canLaunchSwarm ? (
            <div className="flex min-h-0 flex-1 flex-col overflow-y-auto p-3.5">
              <SwarmTier1GateCard
                workspaceId={workspaceId}
                analystId={callerRbac.analystId || analystId}
                escalations={swarm.escalations}
                defaultScopeType={swarm.effectiveScopeType}
                defaultScopeId={swarm.effectiveScopeId}
                onSubmitEscalation={swarm.handleSubmitEscalation}
              />
            </div>
          ) : (
            <SwarmCoordinatorChat
              kickoffContext={kickoffContext}
              boundTenantId={
                kickoffContext?.scopeType === "queue"
                  ? kickoffContext.tenantId || activeMission?.tenant_id || ""
                  : undefined
              }
              killSwitchEngaged={killSwitchEngaged}
              canLaunch={callerRbac.canLaunchSwarm}
              isRunning={swarm.isRunning}
              planningBusy={swarm.planningBusy}
              messages={swarm.planMessages}
              workers={swarm.workers}
              draft={swarm.draft}
              planCollapsed={swarm.planCollapsed}
              planLaunched={swarm.planLaunched}
              accessibleModels={swarm.accessibleModels}
              modelsLoading={swarm.modelsLoading}
              enabledIntegrations={enabledIntegrations}
              onSendMessage={(text) => swarm.handleSendCoordinatorMessage(text)}
              onUpdateDraft={swarm.setDraft}
              onTogglePlanCollapsed={() => swarm.setPlanCollapsed((c) => !c)}
              onDismissDraft={swarm.handleDismissDraft}
              onResetConversation={swarm.handleStartNewSwarm}
              onRefreshModels={() => void swarm.handleRefreshAccessibleModels()}
              onOpenSettings={onOpenSettings}
              onApproveAndLaunch={() => void swarm.handleLaunch()}
              onStop={() => void swarm.handleStop()}
            />
          )}
        </div>

        <div
          role="separator"
          tabIndex={0}
          data-testid="swarm-split-resizer"
          aria-orientation="vertical"
          aria-label="Resize Swarm panes"
          aria-valuenow={splitPct}
          aria-valuemin={28}
          aria-valuemax={56}
          style={{ left: `calc(${splitPct}% - 5px)` }}
          onPointerDown={startSplitResize}
          onKeyDown={(e) => {
            const step = e.shiftKey ? 5 : 2;
            if (e.key === "ArrowLeft") {
              e.preventDefault();
              setSplitPct((v) => clampSplit(v - step));
            } else if (e.key === "ArrowRight") {
              e.preventDefault();
              setSplitPct((v) => clampSplit(v + step));
            } else if (e.key === "Home") {
              e.preventDefault();
              setSplitPct(28);
            } else if (e.key === "End") {
              e.preventDefault();
              setSplitPct(56);
            }
          }}
          className="group absolute inset-y-0 z-10 hidden w-[10px] cursor-col-resize select-none items-center justify-center focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent lg:flex"
        >
          <span
            aria-hidden="true"
            className="h-10 w-[3px] rounded-full bg-border-strong/60 transition-colors group-hover:bg-accent group-focus-visible:bg-accent"
          />
        </div>

        <div
          data-testid="swarm-sheet-right"
          data-elevation="1"
          style={{
            background: "var(--elev-sheet)",
            boxShadow: "var(--elev-sheet-shadow)",
          }}
          className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden rounded-xl border border-[var(--border-hairline)] p-3.5"
        >
          <div className="mb-2 flex shrink-0 flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              <h2 className="truncate text-sm font-bold text-bright">
                {activeMission?.title ?? "New Investigation Swarm"}
              </h2>
              {swarm.isRunning ? (
                <Badge variant="ok" className="gap-1.5 text-[10px]">
                  <span aria-hidden="true" className="h-1.5 w-1.5 animate-pulse rounded-full bg-ok-bright" />
                  Live
                </Badge>
              ) : activeMission ? (
                <Badge variant="secondary" className="text-[10px]">
                  {activeMission.status}
                </Badge>
              ) : null}
            </div>
          </div>

          <SwarmHandoffBar
            workspaceId={workspaceId}
            tenantId={swarm.effectiveTenant}
            mission={activeMission}
            canOperate={callerRbac.canLaunchSwarm}
            onCloseoutReady={onCloseoutReady}
            onSendToSigmaStudio={onSendToSigmaStudio}
            onPostedToChat={onPostedToChat}
            onLearningProposed={onLearningProposed}
            onLearningCommitted={onLearningCommitted}
            onStatus={announce}
          />

          <Tabs defaultValue="board" className="flex min-h-0 flex-1 flex-col gap-2.5">
            <TabsList className="shrink-0 self-start">
              <TabsTrigger value="board">Board ({boardCount})</TabsTrigger>
              <TabsTrigger value="hypotheses">
                Hypotheses &amp; DAG ({swarm.hypotheses.length})
              </TabsTrigger>
              <TabsTrigger value="members">Members ({swarm.workers.length})</TabsTrigger>
              <TabsTrigger value="evidence">Evidence &amp; Blast-Radius ({swarm.evidence.length})</TabsTrigger>
              <TabsTrigger value="scheduler">Scheduler ({swarm.schedules.length})</TabsTrigger>
            </TabsList>

            <TabsContent value="board" className="mt-0 min-h-0 flex-1">
              <SwarmLiveBoard
                missionId={swarm.activeMissionId}
                events={swarm.events}
                workers={swarm.workers}
                isRunning={swarm.isRunning}
                canOperate={callerRbac.canLaunchSwarm}
                onSteerWorker={swarm.handleSteer}
              />
            </TabsContent>

            <TabsContent value="hypotheses" className="mt-0 min-h-0 flex-1 overflow-y-auto">
              <SwarmHypothesisDagPanel
                mission={activeMission}
                hypotheses={swarm.hypotheses}
                tasks={swarm.tasks}
              />
            </TabsContent>

            <TabsContent value="members" className="mt-0 min-h-0 flex-1 overflow-y-auto">
              <SwarmWorkerGrid
                missionId={swarm.activeMissionId}
                workers={swarm.workers}
                canOperate={callerRbac.canLaunchSwarm}
                onSteerWorker={swarm.handleSteer}
                onStopMission={(id) => swarm.handleStop(id)}
              />
            </TabsContent>

            <TabsContent value="evidence" className="mt-0 min-h-0 flex-1 overflow-y-auto">
              <SwarmEvidenceLedger
                evidence={swarm.evidence}
                seedContext={activeMission?.seed_context}
                onOpenArtifact={(id) => setOpenArtifactId(id)}
              />
            </TabsContent>

            <TabsContent value="scheduler" className="mt-0 min-h-0 flex-1 overflow-y-auto">
              <SwarmSchedulerPanel
                rbac={callerRbac}
                workspaceId={workspaceId}
                tenantId={swarm.effectiveTenant}
                schedules={swarm.schedules}
                onCreateSchedule={async (params) => {
                  const created = await soclensApi.createSwarmSchedule(params);
                  swarm.setSchedules((prev) => [created, ...prev]);
                  announce(`Created ${created.kind} schedule.`);
                }}
                onDeleteSchedule={async (id) => {
                  await soclensApi.deleteSwarmSchedule(workspaceId, swarm.effectiveTenant, id);
                  swarm.setSchedules((prev) => prev.filter((s) => s.id !== id));
                  announce("Deleted schedule.");
                }}
              />
            </TabsContent>
          </Tabs>
        </div>
      </div>

      <SwarmArtifactDrawer
        workspaceId={workspaceId}
        tenantId={swarm.effectiveTenant}
        artifactId={openArtifactId}
        onClose={() => setOpenArtifactId(null)}
      />
    </div>
  );
}
