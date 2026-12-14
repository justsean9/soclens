import { useEffect, useRef, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../components/ui/tabs";
import { SwarmEvidenceLedger } from "../components/swarm/SwarmEvidenceLedger";
import { SwarmLaunchBar } from "../components/swarm/SwarmLaunchBar";
import { SwarmSchedulerPanel } from "../components/swarm/SwarmSchedulerPanel";
import { SwarmTier1GateCard } from "../components/swarm/SwarmTier1GateCard";
import { SwarmWorkerGrid } from "../components/swarm/SwarmWorkerGrid";
import { isLiveTauriRuntime, soclensApi } from "../ipc/client";
import type {
  CallerRbacRoleInfo,
  CallerRbacRoleName,
  SwarmEscalationRequest,
  SwarmEvidenceItem,
  SwarmMission,
  SwarmSchedule,
  SwarmStreamEvent,
  SwarmWorkerState,
} from "../types";

export interface SwarmViewProps {
  workspaceId: string;
  tenantId: string;
  analystId: string;
  callerRbac: CallerRbacRoleInfo;
  killSwitchEngaged: boolean;
  enabledIntegrations: string[];
  initialObjective?: string;
  onRbacUpdated?: (next: CallerRbacRoleInfo) => void;
  onStatus?: (msg: string) => void;
}

export function SwarmView({
  workspaceId,
  tenantId,
  analystId,
  callerRbac,
  killSwitchEngaged,
  enabledIntegrations,
  initialObjective = "",
  onRbacUpdated,
  onStatus,
}: SwarmViewProps) {
  const [objective, setObjective] = useState(
    initialObjective || "Infrastructure-Wide AI Attack Sweep across SIEM, EDR, and OSINT",
  );
  const [missions, setMissions] = useState<SwarmMission[]>([]);
  const [activeMissionId, setActiveMissionId] = useState<string>("");
  const [workers, setWorkers] = useState<SwarmWorkerState[]>([]);
  const [evidence, setEvidence] = useState<SwarmEvidenceItem[]>([]);
  const [escalations, setEscalations] = useState<SwarmEscalationRequest[]>([]);
  const [schedules, setSchedules] = useState<SwarmSchedule[]>([]);
  const [isRunning, setIsRunning] = useState(false);

  // Pre-mounted aria-live="polite" status region with alternating NBSP suffix
  const [liveStatus, setLiveStatus] = useState("");
  const nbspToggleRef = useRef(false);
  function announce(msg: string) {
    nbspToggleRef.current = !nbspToggleRef.current;
    setLiveStatus(nbspToggleRef.current ? `${msg}\u00A0` : msg);
    onStatus?.(msg);
  }

  useEffect(() => {
    if (initialObjective) setObjective(initialObjective);
  }, [initialObjective]);

  async function refreshAll() {
    try {
      const [mList, eList, sList] = await Promise.all([
        soclensApi.listSwarmMissions(workspaceId, tenantId || undefined),
        soclensApi.listSwarmEscalations(workspaceId, tenantId || undefined),
        soclensApi.listSwarmSchedules(workspaceId, tenantId || undefined),
      ]);
      const safeMissions = Array.isArray(mList) ? mList : [];
      setMissions(safeMissions);
      setEscalations(Array.isArray(eList) ? eList : []);
      setSchedules(Array.isArray(sList) ? sList : []);

      const targetId = activeMissionId || safeMissions[0]?.id;
      if (targetId) {
        setActiveMissionId(targetId);
        const detail = await soclensApi.getSwarmMissionDetail(
          workspaceId,
          tenantId || "acme-corp",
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
  }, [workspaceId, tenantId]);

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
            tenant_id: tenantId,
            role: d.role,
            name: d.name,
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
      void refreshAll();
    } else if (evt.event === "missionError") {
      setIsRunning(false);
      announce(`Swarm error: ${evt.data.error}`);
    }
  }

  async function handleLaunch() {
    try {
      setIsRunning(true);
      const mission = await soclensApi.startSwarmMission(
        {
          workspaceId,
          scopeType: "channel",
          scopeId: "ch_general_hunt",
          tenantId: tenantId || "acme-corp",
          objective: objective.trim(),
          maxWorkers: 4,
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

  async function handleStop(missionId = activeMissionId) {
    if (!missionId) return;
    try {
      await soclensApi.stopSwarmMission(workspaceId, tenantId || "acme-corp", missionId);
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
      tenantId || "acme-corp",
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

  const devPreview = !isLiveTauriRuntime();

  return (
    <div className="swarm-container flex h-full flex-col gap-3 overflow-y-auto bg-canvas p-4" data-testid="swarm-view">
      {/* Pre-mounted live status region */}
      <div role="status" aria-live="polite" className="sr-only">
        {liveStatus}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-5 w-5 text-cyan-bright" aria-hidden="true" />
          <h1 className="text-base font-bold text-bright">4x H100 Investigation Swarm</h1>
          <Badge variant={callerRbac.canLaunchSwarm ? "cyan" : "warn"}>
            Role: {callerRbac.role}
          </Badge>
          {missions.length > 0 && (
            <Badge variant="secondary">{missions.length} mission(s)</Badge>
          )}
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
                onClick={() => void handleRoleSwitch(r)}
              >
                {r}
              </Button>
            ))}
          </div>
        )}
      </div>

      {!callerRbac.canLaunchSwarm ? (
        <SwarmTier1GateCard
          workspaceId={workspaceId}
          analystId={callerRbac.analystId || analystId}
          escalations={escalations}
          onSubmitEscalation={handleSubmitEscalation}
        />
      ) : (
        <SwarmLaunchBar
          objective={objective}
          onChangeObjective={setObjective}
          canLaunch={callerRbac.canLaunchSwarm}
          isRunning={isRunning}
          killSwitchEngaged={killSwitchEngaged}
          enabledIntegrations={enabledIntegrations}
          onLaunch={() => void handleLaunch()}
          onStop={() => void handleStop()}
        />
      )}

      <Tabs defaultValue="workers" className="flex-1 space-y-3">
        <TabsList>
          <TabsTrigger value="workers">Workers ({workers.length})</TabsTrigger>
          <TabsTrigger value="evidence">Evidence Ledger ({evidence.length})</TabsTrigger>
          <TabsTrigger value="scheduler">Scheduler ({schedules.length})</TabsTrigger>
        </TabsList>

        <TabsContent value="workers">
          <SwarmWorkerGrid
            missionId={activeMissionId}
            workers={workers}
            canOperate={callerRbac.canLaunchSwarm}
            onSteerWorker={handleSteer}
            onStopMission={(id) => handleStop(id)}
          />
        </TabsContent>

        <TabsContent value="evidence">
          <SwarmEvidenceLedger evidence={evidence} />
        </TabsContent>

        <TabsContent value="scheduler">
          <SwarmSchedulerPanel
            rbac={callerRbac}
            workspaceId={workspaceId}
            tenantId={tenantId || "acme-corp"}
            schedules={schedules}
            onCreateSchedule={async (params) => {
              const created = await soclensApi.createSwarmSchedule(params);
              setSchedules((prev) => [created, ...prev]);
              announce(`Created ${created.kind} schedule.`);
            }}
            onDeleteSchedule={async (id) => {
              await soclensApi.deleteSwarmSchedule(workspaceId, tenantId || "acme-corp", id);
              setSchedules((prev) => prev.filter((s) => s.id !== id));
              announce("Deleted schedule.");
            }}
          />
        </TabsContent>
      </Tabs>
    </div>
  );
}
