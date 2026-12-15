import { useCallback, useEffect, useMemo, useState } from "react";
import { Activity, Cpu, Lock, Play, RefreshCw, Users } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { MultiSelectCombobox } from "../../components/ui/multi-select-combobox";
import {
  SearchableCombobox,
  type ComboboxOption,
} from "../../components/ui/searchable-combobox";
import { Switch } from "../../components/ui/switch";
import { soclensApi } from "../../ipc/client";
import { cn } from "../../lib/utils";
import type {
  AccessibleSwarmModelsReport,
  AiModelsCatalog,
  AiTaskRoutingConfig,
  BenchmarkReport,
} from "../../types";
import { AI_PROVIDERS } from "./aiProviderConfig";

export interface AiTaskRoutingPanelProps {
  catalog: AiModelsCatalog | null;
  accessibleModels?: AccessibleSwarmModelsReport | null;
  draft: Record<string, string>;
  allowLocked: boolean;
  showTechnicalKeys?: boolean;
  onChange: (key: string, value: string) => void;
  onStatus: (msg: string) => void;
}

const ACTIVE_DEFAULT_SENTINEL = "__active_default__";

const PROVIDER_LABEL_BY_ID = new Map(
  AI_PROVIDERS.map((p) => [p.value.toLowerCase(), p.label]),
);

function getProviderLabel(providerId: string): string {
  return PROVIDER_LABEL_BY_ID.get(providerId.toLowerCase()) ?? providerId;
}

function isEmbeddingModel(modelId: string, embedSet: Set<string>): boolean {
  const lower = modelId.toLowerCase();
  return (
    embedSet.has(modelId) ||
    lower.includes("embed") ||
    lower.startsWith("nomic-embed") ||
    lower.startsWith("text-embedding")
  );
}

type TaskSlotKey =
  | "triage_fast_model"
  | "chat_tool_model"
  | "reasoning_lead_model"
  | "learn_model"
  | "verifier_report_model"
  | "naming_model"
  | "embedding_model";

const TASK_SLOTS: Array<{
  key: TaskSlotKey;
  label: string;
  isEmbedding?: boolean;
}> = [
  { key: "triage_fast_model", label: "Queue Triage & Closeout" },
  { key: "chat_tool_model", label: "Dual-Chat & Tool Dispatch" },
  { key: "reasoning_lead_model", label: "Swarm Coordinator & Deep Reasoning" },
  { key: "learn_model", label: "/learn Knowledge Synthesis" },
  { key: "verifier_report_model", label: "@skeptic-verifier & /report" },
  { key: "naming_model", label: "Auto-Naming & Fast JSON Repair" },
  { key: "embedding_model", label: "Embeddings (Semantic Rerank)", isEmbedding: true },
];

export function AiTaskRoutingPanel({
  catalog,
  accessibleModels = null,
  draft,
  allowLocked,
  showTechnicalKeys = false,
  onChange,
  onStatus,
}: AiTaskRoutingPanelProps) {
  const [benchmark, setBenchmark] = useState<BenchmarkReport | null>(null);
  const [benchBusy, setBenchBusy] = useState(false);
  const [benchError, setBenchError] = useState("");

  const [knownAnalysts, setKnownAnalysts] = useState<string[]>([]);
  const [analystsLoading, setAnalystsLoading] = useState(false);

  const hydrateAnalysts = useCallback(async (notify: boolean) => {
    setAnalystsLoading(true);
    try {
      const list = await soclensApi.listKnownAnalysts();
      const cleaned = Array.isArray(list)
        ? Array.from(new Set(list.map((s) => s.trim()).filter(Boolean)))
        : [];
      setKnownAnalysts(cleaned);
      if (notify) {
        onStatus(`Loaded ${cleaned.length} known analyst(s).`);
      }
    } catch (err) {
      if (notify) {
        onStatus(`Failed to load known analysts: ${String(err)}`);
      }
    } finally {
      setAnalystsLoading(false);
    }
  }, [onStatus]);

  useEffect(() => {
    void hydrateAnalysts(false);
  }, [hydrateAnalysts]);

  const rawRoutingJson = draft.ai_task_routing?.trim() || draft.ai_task_routing_json?.trim() || "";

  const routing: AiTaskRoutingConfig = useMemo(() => {
    try {
      const parsed = rawRoutingJson ? JSON.parse(rawRoutingJson) : {};
      return {
        triage_fast_model: parsed.triage_fast_model ?? "",
        chat_tool_model: parsed.chat_tool_model ?? "",
        reasoning_lead_model: parsed.reasoning_lead_model ?? "",
        learn_model: parsed.learn_model ?? "",
        verifier_report_model: parsed.verifier_report_model ?? "",
        naming_model: parsed.naming_model ?? "",
        embedding_model: parsed.embedding_model ?? "",
        non_tool_models: Array.isArray(parsed.non_tool_models) ? parsed.non_tool_models : [],
        model_context_limits: parsed.model_context_limits ?? {},
        failover_chain: Array.isArray(parsed.failover_chain) ? parsed.failover_chain : [],
        llm_bypass_proxy: parsed.llm_bypass_proxy !== false,
      };
    } catch {
      return {
        triage_fast_model: "",
        chat_tool_model: "",
        reasoning_lead_model: "",
        learn_model: "",
        verifier_report_model: "",
        naming_model: "",
        embedding_model: "",
        non_tool_models: [],
        model_context_limits: {},
        failover_chain: [],
        llm_bypass_proxy: true,
      };
    }
  }, [rawRoutingJson]);

  const { baseChatOptions, baseEmbedOptions } = useMemo(() => {
    const chatMap = new Map<string, ComboboxOption>();
    const embedMap = new Map<string, ComboboxOption>();

    const configuredProviders = (catalog?.providers ?? []).filter(
      (p) => p.configured !== false && p.ok,
    );

    for (const p of configuredProviders) {
      const providerLabel = getProviderLabel(p.provider);
      const pEmbedSet = new Set<string>(p.embedding_models ?? []);

      for (const em of pEmbedSet) {
        if (!em || embedMap.has(em)) continue;
        embedMap.set(em, {
          value: em,
          label: em,
          group: providerLabel,
          badge: p.provider,
          keywords: [em, p.provider, providerLabel, "embedding"],
        });
      }

      for (const m of p.models ?? []) {
        if (!m) continue;
        if (isEmbeddingModel(m, pEmbedSet)) {
          if (!embedMap.has(m)) {
            embedMap.set(m, {
              value: m,
              label: m,
              group: providerLabel,
              badge: p.provider,
              keywords: [m, p.provider, providerLabel, "embedding"],
            });
          }
        } else if (!chatMap.has(m)) {
          chatMap.set(m, {
            value: m,
            label: m,
            group: providerLabel,
            badge: p.provider,
            keywords: [m, p.provider, providerLabel],
          });
        }
      }
    }

    for (const am of accessibleModels?.models ?? []) {
      const modelId = (am.model_id ?? "").trim();
      if (!modelId) continue;
      const providerLabel = getProviderLabel(am.provider);
      if (isEmbeddingModel(modelId, new Set())) {
        if (!embedMap.has(modelId)) {
          embedMap.set(modelId, {
            value: modelId,
            label: am.label || modelId,
            group: providerLabel,
            badge: am.provider,
            keywords: [modelId, am.provider, providerLabel],
          });
        }
      } else if (!chatMap.has(modelId)) {
        chatMap.set(modelId, {
          value: modelId,
          label: am.label || modelId,
          group: providerLabel,
          badge: am.provider,
          keywords: [modelId, am.provider, providerLabel],
        });
      }
    }

    return {
      baseChatOptions: Array.from(chatMap.values()),
      baseEmbedOptions: Array.from(embedMap.values()),
    };
  }, [catalog, accessibleModels]);

  function buildSlotOptions(slot: (typeof TASK_SLOTS)[number], currentValue: string): ComboboxOption[] {
    const base = slot.isEmbedding ? baseEmbedOptions : baseChatOptions;
    const opts: ComboboxOption[] = [
      {
        value: ACTIVE_DEFAULT_SENTINEL,
        label: "Active Default Model",
        group: "Default",
        badge: "Auto",
      },
      ...base,
    ];
    const trimmed = currentValue.trim();
    if (trimmed && !base.some((o) => o.value === trimmed)) {
      opts.splice(1, 0, {
        value: trimmed,
        label: trimmed,
        group: "Saved",
        badge: "saved",
      });
    }
    return opts;
  }

  function updateRouting(patch: Partial<AiTaskRoutingConfig>) {
    const next: AiTaskRoutingConfig = { ...routing, ...patch };
    onChange("ai_task_routing", JSON.stringify(next));
  }

  const tier2Analysts = useMemo(
    () =>
      (draft.soclens_tier2_analysts ?? "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
    [draft.soclens_tier2_analysts],
  );

  const analystOptions = useMemo<ComboboxOption[]>(
    () =>
      knownAnalysts.map((a) => ({
        value: a,
        label: a,
        keywords: [a],
      })),
    [knownAnalysts],
  );

  async function handleRunBenchmark() {
    setBenchBusy(true);
    setBenchError("");
    try {
      const report = await soclensApi.runLocalModelBenchmark(routing.triage_fast_model);
      setBenchmark(report);
      onStatus(
        `Purple-Team Benchmark complete: F1=${(report.metrics.f1 * 100).toFixed(1)}%, p95=${report.metrics.p95_ms}ms`,
      );
    } catch (err) {
      setBenchError(String(err));
    } finally {
      setBenchBusy(false);
    }
  }

  return (
    <Card className="sl-card space-y-4 border-border/70 p-4" data-testid="ai-task-routing-panel">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Cpu className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
          <h3 className="text-sm font-bold text-bright">AI Task &amp; Swarm Role Routing</h3>
          <Badge variant="cyan">7 Task Slots</Badge>
        </div>

        <label className="flex items-center gap-2 text-xs text-foreground">
          <Switch
            checked={routing.llm_bypass_proxy}
            onCheckedChange={(checked) => updateRouting({ llm_bypass_proxy: checked })}
            aria-label="Bypass HTTP proxy for local/private AI endpoints"
          />
          <span>Bypass HTTP proxy for local/private AI endpoints</span>
        </label>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
        {TASK_SLOTS.map((slot) => {
          const rawValue = (routing[slot.key] ?? "").trim();
          const comboValue = rawValue || ACTIVE_DEFAULT_SENTINEL;
          const slotOptions = buildSlotOptions(slot, rawValue);
          return (
            <div key={slot.key} className="space-y-1">
              <label
                htmlFor={`slot-${slot.key}`}
                className="block text-[11px] font-semibold text-muted-foreground"
              >
                {slot.label}
              </label>
              <SearchableCombobox
                id={`slot-${slot.key}`}
                ariaLabel={slot.label}
                value={comboValue}
                options={slotOptions}
                onValueChange={(val) =>
                  updateRouting({ [slot.key]: val === ACTIVE_DEFAULT_SENTINEL ? "" : val })
                }
              />
            </div>
          );
        })}
      </div>

      <div className="space-y-1.5 border-t border-border/50 pt-3">
        <div className="flex items-center gap-2">
          <Users className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
          <label
            htmlFor="soclens-tier2-analysts-input"
            className="text-xs font-semibold text-bright"
          >
            Tier-2 Swarm Operators
            {showTechnicalKeys && (
              <span className="ml-1 font-mono text-[0.65625rem] font-normal text-dim">
                (soclens_tier2_analysts)
              </span>
            )}
          </label>
          {!allowLocked && (
            <Badge variant="warn" className="gap-1">
              <Lock className="h-3 w-3" aria-hidden="true" />
              Admin Only
            </Badge>
          )}
        </div>
        <div className="flex items-start gap-1.5">
          <MultiSelectCombobox
            id="soclens-tier2-analysts-input"
            ariaLabel="Tier-2 Swarm Operators"
            values={tier2Analysts}
            options={analystOptions}
            allowCustomTags={false}
            loading={analystsLoading}
            disabled={!allowLocked || (knownAnalysts.length === 0 && tier2Analysts.length === 0)}
            placeholder={
              knownAnalysts.length === 0
                ? "No known analysts hydrated yet"
                : "+ Select Tier-2 operator..."
            }
            searchPlaceholder="Search known analysts..."
            emptyMessage="No matching known analysts."
            onValuesChange={(vals) => onChange("soclens_tier2_analysts", vals.join(", "))}
          />
          <Button
            type="button"
            variant="outline"
            size="icon"
            disabled={!allowLocked || analystsLoading}
            onClick={() => void hydrateAnalysts(true)}
            aria-label="Refresh known analysts"
            title="Refresh known analysts"
            className="h-8 w-8 shrink-0"
          >
            <RefreshCw
              className={cn("h-3.5 w-3.5", analystsLoading && "animate-spin")}
              aria-hidden="true"
            />
          </Button>
        </div>
      </div>

      <div className="space-y-3 border-t border-border/50 pt-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
            <span className="text-xs font-bold text-bright">Purple-Team Triage Benchmark</span>
          </div>
          <Button
            type="button"
            variant="cyan"
            size="sm"
            disabled={benchBusy}
            onClick={() => void handleRunBenchmark()}
            data-testid="run-benchmark-btn"
            className="gap-1.5"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            {benchBusy ? "Running Benchmark..." : "Run Live Purple-Team Benchmark"}
          </Button>
        </div>

        {benchError && (
          <div className="rounded border border-danger/50 bg-danger-bg px-3 py-2 text-xs text-danger-bright">
            {benchError}
          </div>
        )}

        {benchmark && (
          <div
            className="grid grid-cols-2 gap-2 sm:grid-cols-5"
            data-testid="benchmark-metrics-cards"
          >
            <div className="rounded border border-border/60 bg-surface p-2.5 text-center">
              <div className="text-[10px] uppercase text-muted-foreground">Precision</div>
              <div className="font-mono text-sm font-bold text-ok-bright">
                {(benchmark.metrics.precision * 100).toFixed(1)}%
              </div>
            </div>
            <div className="rounded border border-border/60 bg-surface p-2.5 text-center">
              <div className="text-[10px] uppercase text-muted-foreground">Recall</div>
              <div className="font-mono text-sm font-bold text-cyan-bright">
                {(benchmark.metrics.recall * 100).toFixed(1)}%
              </div>
            </div>
            <div className="rounded border border-border/60 bg-surface p-2.5 text-center">
              <div className="text-[10px] uppercase text-muted-foreground">F1 Score</div>
              <div className="font-mono text-sm font-bold text-bright">
                {(benchmark.metrics.f1 * 100).toFixed(1)}%
              </div>
            </div>
            <div className="rounded border border-border/60 bg-surface p-2.5 text-center">
              <div className="text-[10px] uppercase text-muted-foreground">p50 Latency</div>
              <div className="font-mono text-sm font-bold text-bright">
                {benchmark.metrics.p50_ms}ms
              </div>
            </div>
            <div className="rounded border border-border/60 bg-surface p-2.5 text-center">
              <div className="text-[10px] uppercase text-muted-foreground">p95 Latency</div>
              <div className="font-mono text-sm font-bold text-bright">
                {benchmark.metrics.p95_ms}ms
              </div>
            </div>
          </div>
        )}
      </div>
    </Card>
  );
}
