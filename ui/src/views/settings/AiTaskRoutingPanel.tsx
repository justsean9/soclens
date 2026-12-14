import { useMemo, useState } from "react";
import { Activity, Cpu, Lock, Play, Users } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { soclensApi } from "../../ipc/client";
import type { AiModelsCatalog, AiTaskRoutingConfig, BenchmarkReport } from "../../types";

export interface AiTaskRoutingPanelProps {
  catalog: AiModelsCatalog | null;
  draft: Record<string, string>;
  allowLocked: boolean;
  onChange: (key: string, value: string) => void;
  onStatus: (msg: string) => void;
}

const ACTIVE_DEFAULT_SENTINEL = "__active_default__";
const DEFAULT_EMBED_MODELS = ["nomic-embed-text"];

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
  defaultModel: string;
  isEmbedding?: boolean;
}> = [
  { key: "triage_fast_model", label: "Queue Triage & Closeout", defaultModel: "" },
  { key: "chat_tool_model", label: "Dual-Chat & Tool Dispatch", defaultModel: "" },
  { key: "reasoning_lead_model", label: "Swarm Coordinator & Deep Reasoning", defaultModel: "" },
  { key: "learn_model", label: "/learn Knowledge Synthesis", defaultModel: "" },
  { key: "verifier_report_model", label: "@skeptic-verifier & /report", defaultModel: "" },
  { key: "naming_model", label: "Auto-Naming & Fast JSON Repair", defaultModel: "" },
  { key: "embedding_model", label: "Embeddings (Semantic Rerank)", defaultModel: "nomic-embed-text", isEmbedding: true },
];

export function AiTaskRoutingPanel({
  catalog,
  draft,
  allowLocked,
  onChange,
  onStatus,
}: AiTaskRoutingPanelProps) {
  const [benchmark, setBenchmark] = useState<BenchmarkReport | null>(null);
  const [benchBusy, setBenchBusy] = useState(false);
  const [benchError, setBenchError] = useState("");

  const routing: AiTaskRoutingConfig = useMemo(() => {
    try {
      const parsed = draft.ai_task_routing_json ? JSON.parse(draft.ai_task_routing_json) : {};
      return {
        triage_fast_model: parsed.triage_fast_model ?? "",
        chat_tool_model: parsed.chat_tool_model ?? "",
        reasoning_lead_model: parsed.reasoning_lead_model ?? "",
        learn_model: parsed.learn_model ?? "",
        verifier_report_model: parsed.verifier_report_model ?? "",
        naming_model: parsed.naming_model ?? "",
        embedding_model: parsed.embedding_model || "nomic-embed-text",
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
        embedding_model: "nomic-embed-text",
        non_tool_models: [],
        model_context_limits: {},
        failover_chain: [],
        llm_bypass_proxy: true,
      };
    }
  }, [draft.ai_task_routing_json]);

  const { chatModels, embedModels } = useMemo(() => {
    const embedSet = new Set<string>(catalog?.embedding_models ?? DEFAULT_EMBED_MODELS);
    const raw = new Set<string>();
    for (const p of catalog?.providers ?? []) {
      if (p.configured === false || !p.ok) continue;
      for (const m of p.models ?? []) {
        if (isEmbeddingModel(m, embedSet)) {
          embedSet.add(m);
        } else {
          raw.add(m);
        }
      }
    }
    return {
      chatModels: Array.from(raw),
      embedModels: Array.from(embedSet),
    };
  }, [catalog]);

  function updateRouting(patch: Partial<AiTaskRoutingConfig>) {
    const next: AiTaskRoutingConfig = { ...routing, ...patch };
    onChange("ai_task_routing_json", JSON.stringify(next));
  }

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
          const options = slot.isEmbedding ? embedModels : chatModels;
          const rawValue = routing[slot.key] ?? slot.defaultModel;
          const selectValue = slot.isEmbedding
            ? (options.includes(rawValue) ? rawValue : options[0] ?? rawValue)
            : (rawValue && options.includes(rawValue) ? rawValue : ACTIVE_DEFAULT_SENTINEL);
          return (
            <div key={slot.key} className="space-y-1">
              <label
                htmlFor={`slot-${slot.key}`}
                className="block text-[11px] font-semibold text-muted-foreground"
              >
                {slot.label}
              </label>
              <Select
                value={selectValue}
                onValueChange={(val) =>
                  updateRouting({ [slot.key]: val === ACTIVE_DEFAULT_SENTINEL ? "" : val })
                }
              >
                <SelectTrigger id={`slot-${slot.key}`} className="h-8 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {!slot.isEmbedding && (
                    <SelectItem value={ACTIVE_DEFAULT_SENTINEL}>Active Default Model</SelectItem>
                  )}
                  {options.map((m) => (
                    <SelectItem key={m} value={m}>
                      {m}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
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
            Tier-2 Swarm Operators (`soclens_tier2_analysts`)
          </label>
          {!allowLocked && (
            <Badge variant="warn" className="gap-1">
              <Lock className="h-3 w-3" aria-hidden="true" />
              Admin Only
            </Badge>
          )}
        </div>
        <Input
          id="soclens-tier2-analysts-input"
          value={draft.soclens_tier2_analysts ?? ""}
          disabled={!allowLocked}
          onChange={(e) => onChange("soclens_tier2_analysts", e.target.value)}
          placeholder="Comma-separated analyst IDs (e.g. alice.analyst, bob.tier2)"
          className="h-8 font-mono text-xs"
        />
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
