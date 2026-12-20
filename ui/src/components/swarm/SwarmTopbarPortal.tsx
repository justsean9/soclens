import { useId, useLayoutEffect, useState } from "react";
import { createPortal } from "react-dom";
import { PanelLeft, Play, Plus, ShieldCheck, Square } from "lucide-react";
import { cn } from "../../lib/utils";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import type { CallerRbacRoleInfo, CallerRbacRoleName, SwarmKickoffContext, SwarmMission } from "../../types";

export interface SwarmTopbarPortalProps {
  callerRbac: CallerRbacRoleInfo;
  activeMission: SwarmMission | null;
  kickoffContext?: SwarmKickoffContext | null;
  isRunning: boolean;
  runningCount: number;
  railOpen: boolean;
  hasSidebarSlot: boolean;
  devPreview: boolean;
  isE2eCapture: boolean;
  onToggleRail: () => void;
  onNewSwarm: () => void;
  onResume: () => void;
  onStop: () => void;
  onRoleSwitch: (role: CallerRbacRoleName) => void;
}

function formatCompactTokens(tokens: number): string {
  if (tokens >= 1_000_000) return `${(tokens / 1_000_000).toFixed(1)}M`;
  if (tokens >= 1_000) return `${Math.round(tokens / 1_000)}k`;
  return String(tokens);
}

function formatElapsed(secs: number): string {
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  if (mins >= 60) {
    const hrs = Math.floor(mins / 60);
    return `${hrs}h ${mins % 60}m`;
  }
  return mins > 0 ? `${mins}m ${rem}s` : `${rem}s`;
}

export function isMissionResumable(mission: SwarmMission | null): boolean {
  if (!mission) return false;
  return (
    mission.status === "paused_checkpoint" ||
    mission.status === "paused" ||
    mission.status === "error"
  );
}

export function SwarmTopbarPortal({
  callerRbac,
  activeMission,
  kickoffContext: _kickoffContext = null,
  isRunning,
  runningCount,
  railOpen,
  hasSidebarSlot,
  devPreview,
  isE2eCapture,
  onToggleRail,
  onNewSwarm,
  onResume,
  onStop,
  onRoleSwitch,
}: SwarmTopbarPortalProps) {
  const [portalHost, setPortalHost] = useState<HTMLElement | null>(() =>
    typeof document !== "undefined" ? document.getElementById("topbar-view-slot") : null,
  );
  const budgetPopoverId = useId();

  useLayoutEffect(() => {
    if (typeof document !== "undefined") {
      setPortalHost(document.getElementById("topbar-view-slot"));
    }
  }, []);

  const phaseIndex = activeMission?.phase_index ?? 0;
  const maxPhases = activeMission?.max_phases ?? activeMission?.budget?.max_phases ?? 4;
  const showPhase = activeMission !== null && (phaseIndex > 0 || activeMission.budget !== undefined);
  const hasBudget = Boolean(activeMission?.usage && activeMission?.budget);
  const canResume = callerRbac.canLaunchSwarm && !isRunning && isMissionResumable(activeMission);

  const content = (
    <div
      data-testid="swarm-topbar"
      className={cn(
        "flex shrink-0 items-center justify-between gap-2",
        portalHost ? "h-full min-w-0 flex-1 flex-nowrap" : "flex-wrap",
      )}
    >
      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
        {!hasSidebarSlot && (
          <Button
            type="button"
            variant="ghost"
            size="icon"
            onClick={onToggleRail}
            aria-expanded={railOpen}
            aria-label="Toggle Swarm history sidebar"
            data-testid="swarm-toggle-rail-btn"
          >
            <PanelLeft className="h-4 w-4" aria-hidden="true" />
          </Button>
        )}
        <ShieldCheck className="h-4 w-4 shrink-0 text-cyan-bright" aria-hidden="true" />
        {portalHost ? (
          <div className="flex min-w-0 items-center gap-1.5 text-[0.8125rem]">
            <span className="font-medium text-muted-foreground">Swarm</span>
            <span className="text-dim">/</span>
            <span className="truncate font-semibold text-bright">
              {activeMission?.title ?? "Investigation Swarm"}
            </span>
          </div>
        ) : (
          <h1 className="text-base font-bold text-bright">Investigation Swarm</h1>
        )}
        {isRunning && (
          <span className="inline-flex shrink-0 items-center gap-1 rounded-full bg-ok-bg px-2 py-px font-mono text-[0.625rem] font-semibold text-ok">
            <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-ok" aria-hidden="true" />
            Live
          </span>
        )}
        {showPhase && (
          <Badge variant="secondary" className="shrink-0 font-mono text-[10px]" data-testid="swarm-topbar-phase">
            Phase {phaseIndex}/{maxPhases}
          </Badge>
        )}
        {hasBudget && activeMission?.usage && activeMission?.budget && (
          <>
            <button
              type="button"
              popoverTarget={budgetPopoverId}
              data-testid="swarm-topbar-budget"
              className="inline-flex shrink-0 items-center rounded-full border border-border bg-bar px-2 py-0.5 font-mono text-[10px] font-semibold text-muted-foreground hover:border-border-strong hover:text-bright"
              title="Inspect Swarm budget usage"
            >
              {activeMission.usage.tool_calls_used}/{activeMission.budget.max_total_tool_calls} tools
            </button>
            <div
              id={budgetPopoverId}
              popover="auto"
              className="w-60 space-y-1.5 p-3 text-xs"
            >
              <div className="font-semibold text-bright">Mission Budget</div>
              <div className="flex justify-between text-[11px] text-muted-foreground">
                <span>Phases</span>
                <span className="font-mono text-bright">
                  {activeMission.usage.phases_completed}/{activeMission.budget.max_phases}
                </span>
              </div>
              <div className="flex justify-between text-[11px] text-muted-foreground">
                <span>Tool calls</span>
                <span className="font-mono text-bright">
                  {activeMission.usage.tool_calls_used}/{activeMission.budget.max_total_tool_calls}
                </span>
              </div>
              <div className="flex justify-between text-[11px] text-muted-foreground">
                <span>Est. tokens</span>
                <span className="font-mono text-bright">
                  {formatCompactTokens(activeMission.usage.estimated_tokens_used)}/
                  {formatCompactTokens(activeMission.budget.max_total_tokens)}
                </span>
              </div>
              <div className="flex justify-between text-[11px] text-muted-foreground">
                <span>Elapsed</span>
                <span className="font-mono text-bright">
                  {formatElapsed(activeMission.usage.elapsed_secs)}/
                  {formatElapsed(activeMission.budget.max_wall_clock_secs)}
                </span>
              </div>
            </div>
          </>
        )}
        {callerRbac.canLaunchSwarm && (
          <Button
            type="button"
            variant="cyan"
            size="xs"
            onClick={onNewSwarm}
            data-testid="swarm-new-mission-btn"
            className="shrink-0 gap-1"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            New Swarm
          </Button>
        )}
        {canResume && (
          <Button
            type="button"
            variant="ok"
            size="xs"
            onClick={onResume}
            data-testid="swarm-resume-mission-btn"
            className="shrink-0 gap-1"
          >
            <Play className="h-3 w-3" aria-hidden="true" />
            Resume
          </Button>
        )}
        {isRunning && callerRbac.canLaunchSwarm && (
          <Button
            type="button"
            variant="destructive"
            size="xs"
            onClick={onStop}
            data-testid="swarm-stop-mission-btn"
            className="shrink-0 gap-1"
          >
            <Square className="h-3 w-3" aria-hidden="true" />
            Stop
          </Button>
        )}
        {runningCount > 0 && (
          <Badge variant="ok" className="shrink-0 gap-1.5" data-testid="swarm-running-count">
            <span aria-hidden="true" className="h-2 w-2 animate-pulse rounded-full bg-ok-bright" />
            {runningCount} running
          </Badge>
        )}
      </div>

      {devPreview && !isE2eCapture && (
        <div
          className="flex shrink-0 items-center gap-1 rounded-md border border-border bg-bar px-2 py-0.5"
          data-testid="dev-preview-rbac-switcher"
        >
          <span className="text-[10.5px] font-semibold text-muted-foreground">Preview RBAC:</span>
          {(["analyst", "tier2_analyst", "admin"] as const).map((r) => (
            <Button
              key={r}
              type="button"
              size="xs"
              variant={callerRbac.role === r ? "cyan" : "ghost"}
              onClick={() => onRoleSwitch(r)}
            >
              {r}
            </Button>
          ))}
        </div>
      )}
    </div>
  );

  return portalHost ? createPortal(content, portalHost) : content;
}
