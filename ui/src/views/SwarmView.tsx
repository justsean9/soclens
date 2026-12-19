import { useLayoutEffect, useMemo, useRef, useState } from "react";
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
    <div className="swarm-container flex h-full flex-col gap-3 overflow-y-auto bg-canvas p-4 lg:overflow-hidden" data-testid="swarm-view">
      {/* Pre-mounted live status region */}
      <div role="status" aria-live="polite" className="sr-only">
        {liveStatus}
      </div>

      <SwarmTopbarPortal
        callerRbac={callerRbac}
        activeMission={activeMission}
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

      <div className="flex min-h-0 flex-1 flex-col gap-3 lg:flex-row lg:overflow-hidden">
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

        <div className="flex min-h-0 min-w-0 flex-1 flex-col lg:max-w-[44%]">
          {!callerRbac.canLaunchSwarm ? (
            <SwarmTier1GateCard
              workspaceId={workspaceId}
              analystId={callerRbac.analystId || analystId}
              escalations={swarm.escalations}
              defaultScopeType={swarm.effectiveScopeType}
              defaultScopeId={swarm.effectiveScopeId}
              onSubmitEscalation={swarm.handleSubmitEscalation}
            />
          ) : (
            <SwarmCoordinatorChat
              kickoffContext={kickoffContext}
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

        <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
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
