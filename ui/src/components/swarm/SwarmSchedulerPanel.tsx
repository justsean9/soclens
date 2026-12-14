import { useState } from "react";
import { CalendarClock, Clock, Lock, Plus, Trash2 } from "lucide-react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card } from "../ui/card";
import { Input } from "../ui/input";
import type { CallerRbacRoleInfo, SwarmSchedule } from "../../types";

export interface SwarmSchedulerPanelProps {
  rbac: CallerRbacRoleInfo;
  workspaceId: string;
  tenantId: string;
  schedules: SwarmSchedule[];
  onCreateSchedule: (params: {
    workspaceId: string;
    tenantId: string;
    kind: "watch" | "cron";
    prompt: string;
    cronExpr?: string;
    timezone: string;
    ttlSecs?: number;
  }) => Promise<void>;
  onDeleteSchedule: (scheduleId: string) => Promise<void>;
}

export function SwarmSchedulerPanel({
  rbac,
  workspaceId,
  tenantId,
  schedules,
  onCreateSchedule,
  onDeleteSchedule,
}: SwarmSchedulerPanelProps) {
  const [watchPrompt, setWatchPrompt] = useState("");
  const [watchMinutes, setWatchMinutes] = useState("60");
  const [cronPrompt, setCronPrompt] = useState("");
  const [cronExpr, setCronExpr] = useState("*/30 * * * *");
  const [cronTz, setCronTz] = useState("UTC");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function handleCreateWatch(e: React.FormEvent) {
    e.preventDefault();
    const mins = Number(watchMinutes);
    if (!Number.isFinite(mins) || mins < 15 || mins > 480) {
      setError("Watch TTL must be between 15 minutes and 480 minutes (8h).");
      return;
    }
    if (!watchPrompt.trim()) {
      setError("Enter a watch objective.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      await onCreateSchedule({
        workspaceId,
        tenantId,
        kind: "watch",
        prompt: watchPrompt.trim(),
        timezone: "UTC",
        ttlSecs: Math.round(mins * 60),
      });
      setWatchPrompt("");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateCron(e: React.FormEvent) {
    e.preventDefault();
    if (!cronPrompt.trim() || !cronExpr.trim()) {
      setError("Enter both a 5-field Cron expression and prompt.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      await onCreateSchedule({
        workspaceId,
        tenantId,
        kind: "cron",
        prompt: cronPrompt.trim(),
        cronExpr: cronExpr.trim(),
        timezone: cronTz.trim() || "UTC",
      });
      setCronPrompt("");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4" data-testid="swarm-scheduler-panel">
      {error && (
        <div className="rounded border border-danger/50 bg-danger-bg px-3 py-2 text-xs text-danger-bright">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <Card className="space-y-3 border-border/70 bg-card p-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              <Clock className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
              <h3 className="text-xs font-bold text-bright">Bounded /watch Timer (15m–8h)</h3>
            </div>
            <Badge variant={rbac.canLaunchSwarm ? "cyan" : "warn"}>
              {rbac.canLaunchSwarm ? "Tier-2+ Enabled" : "Tier-2 Required"}
            </Badge>
          </div>
          <form onSubmit={(e) => void handleCreateWatch(e)} className="space-y-2.5">
            <label className="block space-y-1">
              <span className="text-[11px] font-medium text-muted-foreground">Watch Objective</span>
              <Input
                value={watchPrompt}
                onChange={(e) => setWatchPrompt(e.target.value)}
                disabled={!rbac.canLaunchSwarm}
                placeholder="e.g. Watch 203.0.113.42 egress spikes on acme-corp"
                className="h-8 text-xs"
                data-testid="watch-prompt-input"
              />
            </label>
            <div className="flex items-end gap-2">
              <label className="w-36 space-y-1">
                <span className="text-[11px] font-medium text-muted-foreground">TTL (minutes, 15–480)</span>
                <Input
                  type="number"
                  min={15}
                  max={480}
                  value={watchMinutes}
                  onChange={(e) => setWatchMinutes(e.target.value)}
                  disabled={!rbac.canLaunchSwarm}
                  className="h-8 text-xs"
                  data-testid="watch-ttl-input"
                />
              </label>
              <Button
                type="submit"
                size="sm"
                variant="cyan"
                disabled={!rbac.canLaunchSwarm || busy}
                data-testid="create-watch-btn"
                className="gap-1"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                Start /watch
              </Button>
            </div>
          </form>
        </Card>

        <Card className="space-y-3 border-border/70 bg-card p-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              <CalendarClock className="h-4 w-4 text-purple" aria-hidden="true" />
              <h3 className="text-xs font-bold text-bright">Standing 5-Field Cron Hunt</h3>
            </div>
            <Badge variant={rbac.canManageStandingCron ? "ok" : "warn"} className="gap-1">
              {!rbac.canManageStandingCron && <Lock className="h-3 w-3" aria-hidden="true" />}
              {rbac.canManageStandingCron ? "Admin Enabled" : "Admin Only"}
            </Badge>
          </div>
          <p className="text-[11px] text-muted-foreground">
            Any configured API-key or local AI provider is supported for Standing Cron; user-delegated M365 Copilot is excluded.
          </p>
          <form onSubmit={(e) => void handleCreateCron(e)} className="space-y-2.5">
            <label className="block space-y-1">
              <span className="text-[11px] font-medium text-muted-foreground">Standing Hunt Prompt</span>
              <Input
                value={cronPrompt}
                onChange={(e) => setCronPrompt(e.target.value)}
                disabled={!rbac.canManageStandingCron}
                placeholder="e.g. Hourly multi-provider sweep for encoded PowerShell"
                className="h-8 text-xs"
                data-testid="cron-prompt-input"
              />
            </label>
            <div className="flex flex-wrap items-end gap-2">
              <label className="w-36 space-y-1">
                <span className="text-[11px] font-medium text-muted-foreground">5-Field Cron</span>
                <Input
                  value={cronExpr}
                  onChange={(e) => setCronExpr(e.target.value)}
                  disabled={!rbac.canManageStandingCron}
                  className="h-8 font-mono text-xs"
                  data-testid="cron-expr-input"
                />
              </label>
              <label className="w-28 space-y-1">
                <span className="text-[11px] font-medium text-muted-foreground">Timezone</span>
                <Input
                  value={cronTz}
                  onChange={(e) => setCronTz(e.target.value)}
                  disabled={!rbac.canManageStandingCron}
                  className="h-8 font-mono text-xs"
                />
              </label>
              <Button
                type="submit"
                size="sm"
                variant="default"
                disabled={!rbac.canManageStandingCron || busy}
                data-testid="create-cron-btn"
                className="gap-1"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                Save Cron
              </Button>
            </div>
          </form>
        </Card>
      </div>

      <Card className="border-border/70 bg-card p-4">
        <h3 className="mb-2 text-xs font-bold text-bright">Active Swarm Schedules ({schedules.length})</h3>
        {schedules.length === 0 ? (
          <p className="text-xs text-muted-foreground">No active schedules in this workspace.</p>
        ) : (
          <div className="space-y-2">
            {schedules.map((s) => {
              const canDelete = s.kind === "cron" ? rbac.canManageStandingCron : rbac.canLaunchSwarm;
              return (
                <div
                  key={s.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border border-border/60 bg-surface px-3 py-2 text-xs"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-2">
                      <Badge variant={s.kind === "cron" ? "purple" : "cyan"}>{s.kind}</Badge>
                      <code className="font-mono text-[11px] text-bright">
                        {s.kind === "cron"
                          ? `${s.cron_expr} (${s.timezone})`
                          : `TTL ${Math.round((s.ttl_secs ?? 3600) / 60)}m`}
                      </code>
                    </div>
                    <div className="truncate text-muted-foreground">{s.prompt}</div>
                  </div>
                  <Button
                    type="button"
                    size="xs"
                    variant="destructive"
                    disabled={!canDelete}
                    aria-label={`Delete schedule ${s.id}`}
                    onClick={() => void onDeleteSchedule(s.id)}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  </Button>
                </div>
              );
            })}
          </div>
        )}
      </Card>
    </div>
  );
}
