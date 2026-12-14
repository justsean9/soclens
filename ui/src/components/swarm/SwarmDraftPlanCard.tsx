import { useMemo } from "react";
import { Play, Square, Wrench } from "lucide-react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card } from "../ui/card";
import type { AiModelsCatalog, SwarmDraftPlan, SwarmRole } from "../../types";

export interface SwarmDraftPlanCardProps {
  draft: SwarmDraftPlan;
  modelsCatalog: AiModelsCatalog | null;
  enabledIntegrations: string[];
  canLaunch: boolean;
  isRunning: boolean;
  killSwitchEngaged: boolean;
  onUpdateDraft: (next: SwarmDraftPlan) => void;
  onApproveAndLaunch: () => void;
  onStop: () => void;
}

const CORE_INTEGRATIONS = ["splunk_es", "sentinel_one", "ti_osint", "recorded_future"];

function isEmbeddingModel(modelId: string, embedSet: Set<string>): boolean {
  const lower = modelId.toLowerCase();
  return (
    embedSet.has(modelId) ||
    lower.includes("embed") ||
    lower.startsWith("nomic-embed") ||
    lower.startsWith("text-embedding")
  );
}

export function SwarmDraftPlanCard({
  draft,
  modelsCatalog,
  enabledIntegrations,
  canLaunch,
  isRunning,
  killSwitchEngaged,
  onUpdateDraft,
  onApproveAndLaunch,
  onStop,
}: SwarmDraftPlanCardProps) {
  const modelOptions = useMemo(() => {
    const embedSet = new Set<string>(modelsCatalog?.embedding_models ?? ["nomic-embed-text"]);
    const opts: Array<{ value: string; label: string; provider: string; model: string }> = [];
    const seen = new Set<string>();

    for (const p of modelsCatalog?.providers ?? []) {
      for (const m of p.models ?? []) {
        if (isEmbeddingModel(m, embedSet)) continue;
        const value = `${p.provider}::${m}`;
        if (!seen.has(value)) {
          seen.add(value);
          opts.push({ value, label: `${p.provider} / ${m}`, provider: p.provider, model: m });
        }
      }
    }

    for (const w of draft.workers) {
      if (!w.provider || !w.model_id) continue;
      const value = `${w.provider}::${w.model_id}`;
      if (!seen.has(value)) {
        seen.add(value);
        opts.push({
          value,
          label: `${w.provider} / ${w.model_id}`,
          provider: w.provider,
          model: w.model_id,
        });
      }
    }

    return opts;
  }, [modelsCatalog, draft.workers]);

  const integrationPills = useMemo(() => {
    const enabledSet = new Set(
      enabledIntegrations.length > 0 ? enabledIntegrations : draft.enabled_integrations,
    );
    const all = Array.from(new Set([...enabledSet, ...CORE_INTEGRATIONS]));
    return all.map((id) => ({ id, enabled: enabledSet.has(id) }));
  }, [enabledIntegrations, draft.enabled_integrations]);

  const enabledWorkersCount = draft.workers.filter((w) => w.enabled).length;

  function toggleWorker(role: SwarmRole) {
    onUpdateDraft({
      ...draft,
      workers: draft.workers.map((w) => (w.role === role ? { ...w, enabled: !w.enabled } : w)),
    });
  }

  function changeWorkerModel(role: SwarmRole, combined: string) {
    const [provider, ...rest] = combined.split("::");
    const model_id = rest.join("::");
    onUpdateDraft({
      ...draft,
      workers: draft.workers.map((w) =>
        w.role === role ? { ...w, provider: provider || w.provider, model_id: model_id || w.model_id } : w,
      ),
    });
  }

  return (
    <Card
      data-testid="swarm-draft-plan-card"
      className="space-y-3 border-cyan/30 bg-surface/90 p-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-xs font-bold text-bright">Draft Swarm Plan</div>
        <Badge variant="cyan">
          {enabledWorkersCount}/{draft.workers.length} Workers Active
        </Badge>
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

      <div className="space-y-1.5">
        {draft.workers.map((w) => {
          const currentVal = `${w.provider}::${w.model_id}`;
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
                  aria-label={`Enable ${w.name}`}
                  className="h-3.5 w-3.5 accent-cyan-400"
                />
                <div className="min-w-0">
                  <div className="font-semibold text-bright">{w.name}</div>
                  <div className="truncate text-[10.5px] text-muted-foreground">{w.task_summary}</div>
                </div>
              </label>

              <select
                aria-label={`Provider and model for ${w.name}`}
                data-testid={`worker-model-select-${w.role}`}
                value={currentVal}
                disabled={isRunning || !w.enabled}
                onChange={(e) => changeWorkerModel(w.role, e.target.value)}
                className="h-7 max-w-[210px] rounded border border-border bg-surface px-2 font-mono text-[11px] text-foreground focus:border-cyan-bright focus:outline-none"
              >
                {modelOptions.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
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
          disabled={!canLaunch || isRunning || killSwitchEngaged || enabledWorkersCount === 0}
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
