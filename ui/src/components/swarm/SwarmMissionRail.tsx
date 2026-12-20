import { useMemo, useState } from "react";
import { Plus, Search, Sparkles } from "lucide-react";
import { Button } from "../ui/button";
import { Input } from "../ui/input";
import type { SwarmMission } from "../../types";

export interface SwarmMissionRailProps {
  missions: SwarmMission[];
  activeMissionId: string;
  runningMissionIds: string[];
  canLaunchSwarm: boolean;
  onSelectMission: (missionId: string) => void;
  onNewSwarm: () => void;
}

function formatShortTime(iso: string): string {
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return "";
  return dt.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  });
}

export function SwarmMissionRail({
  missions,
  activeMissionId,
  runningMissionIds,
  canLaunchSwarm,
  onSelectMission,
  onNewSwarm,
}: SwarmMissionRailProps) {
  const [query, setQuery] = useState("");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return missions;
    return missions.filter(
      (m) =>
        m.title.toLowerCase().includes(q) ||
        m.objective.toLowerCase().includes(q) ||
        m.coordinator_model.toLowerCase().includes(q),
    );
  }, [missions, query]);

  return (
    <div
      data-testid="swarm-mission-rail"
      className="flex h-full min-h-0 flex-col gap-2 overflow-hidden bg-transparent px-1 pt-1"
    >
      <div className="flex shrink-0 items-center justify-between gap-1.5 px-1.5 pb-1">
        <div className="flex items-center gap-1.5">
          <span className="text-[0.625rem] font-semibold uppercase tracking-wider text-dim">Missions</span>
          <span className="font-mono text-[0.625rem] tabular-nums text-muted-foreground">
            {missions.length}
          </span>
        </div>
        {canLaunchSwarm && (
          <Button
            type="button"
            variant="ghost"
            size="xs"
            onClick={onNewSwarm}
            data-testid="swarm-rail-new-btn"
            className="h-6 gap-1 px-1.5 text-[0.65625rem] text-accent-bright hover:bg-hover"
          >
            <Plus className="h-3 w-3" aria-hidden="true" />
            New
          </Button>
        )}
      </div>

      {missions.length > 3 && (
        <label className="relative block shrink-0">
          <span className="sr-only">Filter swarm missions</span>
          <Search
            className="pointer-events-none absolute left-2 top-1/2 h-3 w-3 -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter swarms..."
            className="h-7 pl-6 text-[11px]"
          />
        </label>
      )}

      <div className="min-h-0 flex-1 space-y-1 overflow-y-auto pr-0.5">
        {activeMissionId === "" && canLaunchSwarm && (
          <div
            data-testid="swarm-rail-new-active"
            className="flex items-center gap-2 rounded-md border border-cyan/40 bg-cyan/10 px-2.5 py-2 text-xs text-bright"
          >
            <Sparkles className="h-3.5 w-3.5 shrink-0 text-cyan-bright" aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <div className="truncate font-semibold">New Swarm</div>
              <div className="truncate text-[10px] text-muted-foreground">
                Ready in @coordinator
              </div>
            </div>
          </div>
        )}

        {filtered.length === 0 ? (
          <div className="px-2 py-4 text-center text-[11px] text-muted-foreground">
            {missions.length === 0
              ? "No past swarms yet. Start one with @coordinator."
              : "No swarms match filter."}
          </div>
        ) : (
          filtered.map((m) => {
            const isActive = m.id === activeMissionId;
            const isLive = runningMissionIds.includes(m.id) || m.status === "running";
            const dotClass = isLive
              ? "bg-ok animate-pulse"
              : m.status === "completed"
                ? "bg-ok"
                : m.status === "error" || m.status === "aborted"
                  ? "bg-destructive"
                  : "bg-muted-foreground/60";

            return (
              <button
                key={m.id}
                type="button"
                onClick={() => onSelectMission(m.id)}
                aria-current={isActive ? "true" : undefined}
                data-testid={`swarm-mission-item-${m.id}`}
                className={`flex w-full items-start gap-2 rounded-lg px-2.5 py-2 text-left transition-colors ${
                  isActive
                    ? "bg-accent-active text-bright"
                    : "bg-transparent text-foreground hover:bg-hover"
                }`}
              >
                <span
                  aria-hidden="true"
                  className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${dotClass}`}
                />
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex items-center justify-between gap-1">
                    <span className="line-clamp-2 text-[11.5px] font-medium leading-snug">
                      {m.title}
                    </span>
                    {isLive && (
                      <span className="shrink-0 text-[9.5px] font-semibold uppercase text-ok-bright">
                        Live
                      </span>
                    )}
                  </div>
                  <div className="flex items-center justify-between gap-1 text-[10px] text-muted-foreground">
                    <span className="truncate">{formatShortTime(m.created_at)}</span>
                    <span className="max-w-[90px] truncate font-mono">{m.coordinator_model}</span>
                  </div>
                </div>
              </button>
            );
          })
        )}
      </div>
    </div>
  );
}
