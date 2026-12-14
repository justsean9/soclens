import { useRef, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../components/ui/tabs";
import { SwarmCoordinatorChat } from "../components/swarm/SwarmCoordinatorChat";
import { SwarmEvidenceLedger } from "../components/swarm/SwarmEvidenceLedger";
import { SwarmSchedulerPanel } from "../components/swarm/SwarmSchedulerPanel";
import { SwarmTier1GateCard } from "../components/swarm/SwarmTier1GateCard";
import { SwarmWorkerGrid } from "../components/swarm/SwarmWorkerGrid";
import { useSwarmMissionState } from "../components/swarm/useSwarmMissionState";
import { isLiveTauriRuntime, soclensApi } from "../ipc/client";
import type {
  CallerRbacRoleInfo,
  SwarmKickoffContext,
} from "../types";

export interface SwarmViewProps {
  workspaceId: string;
  tenantId: string;
  analystId: string;
  callerRbac: CallerRbacRoleInfo;
  killSwitchEngaged: boolean;
  enabledIntegrations: string[];
  kickoffContext?: SwarmKickoffContext | null;
  onRbacUpdated?: (next: CallerRbacRoleInfo) => void;
  onOpenSettings?: () => void;
  onStatus?: (msg: string) => void;
}

export function SwarmView({
  workspaceId,
  tenantId,
  analystId,
  callerRbac,
  killSwitchEngaged,
  enabledIntegrations,
  kickoffContext = null,
  onRbacUpdated,
  onOpenSettings,
  onStatus,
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
    onRbacUpdated,
    announce,
  });

  const devPreview = !isLiveTauriRuntime();

  return (
    <div className="swarm-container flex h-full flex-col gap-3 overflow-y-auto bg-canvas p-4 lg:overflow-hidden" data-testid="swarm-view">
      {/* Pre-mounted live status region */}
      <div role="status" aria-live="polite" className="sr-only">
        {liveStatus}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-5 w-5 text-cyan-bright" aria-hidden="true" />
          <h1 className="text-base font-bold text-bright">Investigation Swarm</h1>
          <Badge variant={callerRbac.canLaunchSwarm ? "cyan" : "warn"}>
            Role: {callerRbac.role}
          </Badge>
          {swarm.missions.length > 1 ? (
            <select
              aria-label="Select Swarm Mission"
              data-testid="swarm-mission-select"
              value={swarm.activeMissionId}
              onChange={(e) => void swarm.handleSelectMission(e.target.value)}
              className="h-7 max-w-[260px] rounded border border-border bg-surface px-2 text-xs text-foreground focus:border-cyan-bright focus:outline-none"
            >
              {swarm.missions.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.title} ({m.status})
                </option>
              ))}
            </select>
          ) : swarm.missions.length > 0 ? (
            <Badge variant="secondary">{swarm.missions.length} mission(s)</Badge>
          ) : null}
        </div>

        {devPreview && (
          <div
            className="flex items-center gap-1 rounded-md border border-border bg-bar px-2 py-1"
            data-testid="dev-preview-rbac-switcher"
          >
            <span className="text-[10.5px] font-semibold text-muted-foreground">Preview RBAC:</span>
            {(["analyst", "tier2_analyst", "admin"] as const).map((r) => (
              <Button
                key={r}
                type="button"
                size="xs"
                variant={callerRbac.role === r ? "cyan" : "ghost"}
                onClick={() => void swarm.handleRoleSwitch(r)}
              >
                {r}
              </Button>
            ))}
          </div>
        )}
      </div>

      <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 lg:grid-cols-12">
        <div className="flex min-h-0 flex-col lg:col-span-5">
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
              onResetConversation={swarm.handleResetConversation}
              onRefreshModels={() => void swarm.handleRefreshAccessibleModels()}
              onOpenSettings={onOpenSettings}
              onApproveAndLaunch={() => void swarm.handleLaunch()}
              onStop={() => void swarm.handleStop()}
            />
          )}
        </div>

        <div className="flex min-h-0 flex-col lg:col-span-7 lg:overflow-y-auto">
          <Tabs defaultValue="workers" className="flex-1 space-y-3">
            <TabsList>
              <TabsTrigger value="workers">Live Board ({swarm.workers.length})</TabsTrigger>
              <TabsTrigger value="evidence">Evidence &amp; Blast-Radius ({swarm.evidence.length})</TabsTrigger>
              <TabsTrigger value="scheduler">Scheduler ({swarm.schedules.length})</TabsTrigger>
            </TabsList>

            <TabsContent value="workers">
              <SwarmWorkerGrid
                missionId={swarm.activeMissionId}
                workers={swarm.workers}
                canOperate={callerRbac.canLaunchSwarm}
                onSteerWorker={swarm.handleSteer}
                onStopMission={(id) => swarm.handleStop(id)}
              />
            </TabsContent>

            <TabsContent value="evidence">
              <SwarmEvidenceLedger evidence={swarm.evidence} />
            </TabsContent>

            <TabsContent value="scheduler">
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
    </div>
  );
}
