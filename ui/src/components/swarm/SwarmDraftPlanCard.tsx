import { useMemo } from "react";
import { AlertTriangle, Play, RefreshCw, Settings, Square, Wrench } from "lucide-react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card } from "../ui/card";
import { getDraftWorkers, normalizeDraftWorkers } from "./swarmDraftUtils";
import type {
  AccessibleSwarmModel,
  AccessibleSwarmModelsReport,
  SwarmDraftPlan,
  SwarmRole,
} from "../../types";

export interface SwarmDraftPlanCardProps {
  draft: SwarmDraftPlan;
  accessibleModels: AccessibleSwarmModelsReport | null;
  modelsLoading: boolean;
  enabledIntegrations: string[];
  canLaunch: boolean;
  isRunning: boolean;
  killSwitchEngaged: boolean;
  onUpdateDraft: (next: SwarmDraftPlan) => void;
  onRefreshModels: () => void;
  onOpenSettings?: () => void;
  onApproveAndLaunch: () => void;
  onStop: () => void;
}

const CORE_INTEGRATIONS = ["splunk", "sentinelone", "osint", "recorded_future"];

export function SwarmDraftPlanCard({
  draft,
  accessibleModels,
  modelsLoading,
  enabledIntegrations,
  canLaunch,
  isRunning,
  killSwitchEngaged,
  onUpdateDraft,
  onRefreshModels,
  onOpenSettings,
  onApproveAndLaunch,
  onStop,
}: SwarmDraftPlanCardProps) {
  const models = accessibleModels?.models ?? [];
  const hasAccessibleModels = models.length > 0;

  const groupedByProvider = useMemo(() => {
    const groups = new Map<string, AccessibleSwarmModel[]>();
    for (const m of models) {
      const list = groups.get(m.provider) ?? [];
      list.push(m);
      groups.set(m.provider, list);
    }
    return Array.from(groups.entries());
  }, [models]);

  const modelIndex = useMemo(() => {
    const map = new Map<string, AccessibleSwarmModel>();
    for (const m of models) {
      map.set(`${m.provider}::${m.model_id}`, m);
    }
    return map;
  }, [models]);

  const workers = useMemo(() => normalizeDraftWorkers(getDraftWorkers(draft)), [draft]);

  const integrationPills = useMemo(() => {
    const enabledSet = new Set(
      enabledIntegrations.length > 0 ? enabledIntegrations : draft.enabled_integrations,
    );
    const all = Array.from(new Set([...enabledSet, ...CORE_INTEGRATIONS]));
    return all.map((id) => ({ id, enabled: enabledSet.has(id) }));
  }, [enabledIntegrations, draft.enabled_integrations]);

  const enabledWorkersCount = workers.filter((w) => w.enabled).length;

  function toggleWorker(role: SwarmRole) {
    const nextWorkers = workers.map((w) => (w.role === role ? { ...w, enabled: !w.enabled } : w));
    const { workers: _ignoredWorkers, ...rest } = draft;
    onUpdateDraft({
      ...rest,
      recommended_workers: nextWorkers,
    });
  }

  function changeWorkerModel(role: SwarmRole, combined: string) {
    const [provider, ...restModel] = combined.split("::");
    const model_id = restModel.join("::");
    const nextWorkers = workers.map((w) =>
      w.role === role ? { ...w, provider: provider || "", model_id: model_id || "" } : w,
    );
    const { workers: _ignoredWorkers, ...rest } = draft;
    onUpdateDraft({
      ...rest,
      recommended_workers: nextWorkers,
    });
  }

  function changeCoordinatorModel(combined: string) {
    const [provider, ...rest] = combined.split("::");
    const model_id = rest.join("::");
    onUpdateDraft({
      ...draft,
      coordinator_provider: provider || "",
      coordinator_model: model_id || "",
    });
  }

  function renderModelSelectOptions() {
    if (!hasAccessibleModels) {
      return <option value="">No accessible models</option>;
    }
    if (groupedByProvider.length <= 1) {
      return models.map((m) => (
        <option key={`${m.provider}::${m.model_id}`} value={`${m.provider}::${m.model_id}`}>
          {m.label}
        </option>
      ));
    }
    return groupedByProvider.map(([prov, items]) => (
      <optgroup key={prov} label={prov}>
        {items.map((m) => (
          <option key={`${m.provider}::${m.model_id}`} value={`${m.provider}::${m.model_id}`}>
            {m.label}
          </option>
        ))}
      </optgroup>
    ));
  }

  const coordinatorVal =
    draft.coordinator_provider && draft.coordinator_model
      ? `${draft.coordinator_provider}::${draft.coordinator_model}`
      : "";

  return (
    <Card
      data-testid="swarm-draft-plan-card"
      className="space-y-3 border-cyan/30 bg-surface/90 p-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <div className="text-xs font-bold text-bright">Draft Swarm Plan</div>
          <Badge variant={hasAccessibleModels ? "ok" : "warn"} className="text-[10px]">
            {modelsLoading
              ? "Probing access..."
              : `${models.length} accessible (${accessibleModels?.configured_providers.length ?? 0} provider${
                  (accessibleModels?.configured_providers.length ?? 0) === 1 ? "" : "s"
                })`}
          </Badge>
        </div>

        <div className="flex items-center gap-1.5">
          <Button
            type="button"
            variant="ghost"
            size="xs"
            disabled={modelsLoading || isRunning}
            onClick={onRefreshModels}
            data-testid="swarm-refresh-models-btn"
            className="gap-1"
          >
            <RefreshCw className={`h-3 w-3 ${modelsLoading ? "animate-spin" : ""}`} aria-hidden="true" />
            Refresh Models
          </Button>
          <Badge variant="cyan">
            {enabledWorkersCount}/{workers.length} Workers Active
          </Badge>
        </div>
      </div>

      <div className="rounded border border-border/60 bg-card px-2.5 py-1.5 text-xs text-foreground">
        <span className="font-semibold text-muted-foreground">Objective: </span>
        <span data-testid="swarm-draft-objective">{draft.objective}</span>
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <Wrench className="h-3 w-3 text-muted-foreground" aria-hidden="true" />
        {integrationPills.map((integ) => (
          <Badge
            key={integ.id}
            variant={integ.enabled ? "ok" : "secondary"}
            className={integ.enabled ? "text-[10px]" : "text-[10px] opacity-45"}
          >
            {integ.id}
          </Badge>
        ))}
      </div>

      {accessibleModels?.warnings && accessibleModels.warnings.length > 0 && (
        <div
          role="status"
          data-testid="swarm-models-warnings"
          className="space-y-1 rounded border border-warn/40 bg-warn-bg/40 px-2.5 py-2 text-[11px] text-warn-bright"
        >
          {accessibleModels.warnings.map((w, idx) => (
            <div key={idx} className="flex items-start gap-1.5">
              <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />
              <span>{w}</span>
            </div>
          ))}
        </div>
      )}

      {!modelsLoading && !hasAccessibleModels && (
        <div
          role="alert"
          data-testid="swarm-no-accessible-models"
          className="space-y-2 rounded border border-destructive/50 bg-destructive-bg/40 p-2.5 text-xs text-destructive-bright"
        >
          <div className="font-semibold">
            No accessible Swarm models detected for your current credentials.
          </div>
          <p className="text-[11px] text-foreground/85">
            Configure an API key or local endpoint in AI Settings, or refresh models after updating credentials.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              size="xs"
              variant="secondary"
              onClick={onRefreshModels}
              className="gap-1"
            >
              <RefreshCw className="h-3 w-3" aria-hidden="true" />
              Retry Discovery
            </Button>
            {onOpenSettings && (
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={onOpenSettings}
                className="gap-1"
              >
                <Settings className="h-3 w-3" aria-hidden="true" />
                Open AI Settings
              </Button>
            )}
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-border/60 bg-card px-2.5 py-1.5 text-xs">
        <div className="min-w-0">
          <div className="font-semibold text-bright">@coordinator</div>
          <div className="truncate text-[10.5px] text-muted-foreground">
            Decomposes objective and synthesizes findings
          </div>
        </div>
        <select
          aria-label="Provider and model for @coordinator"
          data-testid="coordinator-model-select"
          value={modelIndex.has(coordinatorVal) ? coordinatorVal : ""}
          disabled={isRunning || !hasAccessibleModels}
          onChange={(e) => changeCoordinatorModel(e.target.value)}
          className="h-7 max-w-[220px] rounded border border-border bg-surface px-2 font-mono text-[11px] text-foreground focus:border-cyan-bright focus:outline-none"
        >
          {renderModelSelectOptions()}
        </select>
      </div>

      <div className="space-y-1.5">
        {workers.map((w) => {
          const currentVal = `${w.provider ?? ""}::${w.model_id ?? ""}`;
          const matchedModel = modelIndex.get(currentVal);
          const showTextOnlyBadge =
            matchedModel &&
            !matchedModel.supports_tools &&
            w.role !== "skeptic_verifier" &&
            w.role !== "coordinator";
          return (
            <div
              key={w.role}
              data-testid={`draft-worker-row-${w.role}`}
              className={`flex flex-wrap items-center justify-between gap-2 rounded border border-border/60 bg-card px-2.5 py-1.5 text-xs ${
                w.enabled ? "" : "opacity-55"
              }`}
            >
              <label className="flex min-w-0 flex-1 items-center gap-2">
                <input
                  type="checkbox"
                  checked={w.enabled}
                  disabled={isRunning}
                  onChange={() => toggleWorker(w.role)}
                  aria-label={`Enable ${w.name ?? w.role}`}
                  className="h-3.5 w-3.5 accent-cyan-400"
                />
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <span className="font-semibold text-bright">{w.name ?? `@${w.role}`}</span>
                    {showTextOnlyBadge && (
                      <Badge variant="secondary" className="text-[9.5px]">
                        Text-only
                      </Badge>
                    )}
                  </div>
                  <div className="truncate text-[10.5px] text-muted-foreground">{w.task_summary}</div>
                </div>
              </label>

              <select
                aria-label={`Provider and model for ${w.name ?? w.role}`}
                data-testid={`worker-model-select-${w.role}`}
                value={matchedModel ? currentVal : ""}
                disabled={isRunning || !w.enabled || !hasAccessibleModels}
                onChange={(e) => changeWorkerModel(w.role, e.target.value)}
                className="h-7 max-w-[220px] rounded border border-border bg-surface px-2 font-mono text-[11px] text-foreground focus:border-cyan-bright focus:outline-none"
              >
                {renderModelSelectOptions()}
              </select>
            </div>
          );
        })}
      </div>

      <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
        {isRunning && (
          <Button
            type="button"
            variant="destructive"
            size="sm"
            onClick={onStop}
            data-testid="swarm-stop-btn"
            className="gap-1.5"
          >
            <Square className="h-3.5 w-3.5" aria-hidden="true" />
            Stop Mission
          </Button>
        )}
        <Button
          type="button"
          variant="cyan"
          size="sm"
          disabled={
            !canLaunch ||
            isRunning ||
            killSwitchEngaged ||
            enabledWorkersCount === 0 ||
            !hasAccessibleModels
          }
          onClick={onApproveAndLaunch}
          data-testid="swarm-launch-btn"
          className="gap-1.5"
        >
          <Play className="h-3.5 w-3.5" aria-hidden="true" />
          {isRunning ? "Swarm Running..." : "Approve & Launch Swarm"}
        </Button>
      </div>
    </Card>
  );
}
