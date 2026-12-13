import { useEffect, useRef, useState } from "react";
import { ChevronDown, RefreshCw } from "lucide-react";
import { cn } from "../../lib/utils";
import type { AiModelsCatalog } from "../../types";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Input } from "../ui/input";

interface ChatModelPopoverProps {
  provider: string;
  model: string;
  reasoningEffort: string;
  catalog: AiModelsCatalog | null;
  loading?: boolean;
  onProviderChange: (provider: string) => void;
  onModelChange: (model: string) => void;
  onReasoningEffortChange: (effort: string) => void;
  onRefreshModels: () => void | Promise<void>;
  compact?: boolean;
}

const FALLBACK_PROVIDERS = ["openai", "anthropic", "gemini", "ollama", "copilot"];

export function ChatModelPopover({
  provider,
  model,
  reasoningEffort,
  catalog,
  loading = false,
  onProviderChange,
  onModelChange,
  onReasoningEffortChange,
  onRefreshModels,
  compact = false,
}: ChatModelPopoverProps) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const handlePointerDown = (e: PointerEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("pointerdown", handlePointerDown);
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("pointerdown", handlePointerDown);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [open]);

  const providersList =
    catalog?.providers && catalog.providers.length > 0
      ? catalog.providers.map((p) => p.provider)
      : FALLBACK_PROVIDERS;
  const activeProviderInfo = catalog?.providers.find((p) => p.provider === provider);
  const modelOptions = activeProviderInfo?.models ?? [];
  const hasModelInList = modelOptions.includes(model);
  const isHealthy = activeProviderInfo ? activeProviderInfo.ok : true;

  return (
    <div ref={rootRef} className="relative inline-flex">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        aria-label="Model and reasoning settings"
        className={cn(
          "inline-flex items-center gap-1.5 rounded-full border border-border-strong/70 bg-deep/90 font-mono text-foreground transition-colors hover:border-accent-brand hover:text-bright",
          compact ? "h-6 px-2 text-[0.65625rem]" : "h-7 px-2.5 text-[0.6875rem]",
        )}
      >
        <span
          className={cn(
            "h-1.5 w-1.5 shrink-0 rounded-full",
            isHealthy ? "bg-emerald-400" : "bg-amber-400",
          )}
        />
        <span className="max-w-[180px] truncate">
          {provider || "openai"} · {model || "default"}
        </span>
        {reasoningEffort && reasoningEffort !== "default" && (
          <span className="rounded bg-card px-1 text-[0.59375rem] uppercase text-dim">
            {reasoningEffort}
          </span>
        )}
        <ChevronDown className="h-3 w-3 shrink-0 opacity-70" />
      </button>

      {open && (
        <div
          role="dialog"
          aria-label="Model Configuration"
          className="sl-popover absolute bottom-full right-0 z-50 mb-2 w-72 rounded-xl border border-border-strong bg-popover p-3 text-popover-foreground shadow-2xl"
        >
          <div className="mb-2.5 flex items-center justify-between">
            <span className="text-xs font-semibold text-bright">Model & Reasoning</span>
            {activeProviderInfo && (
              <Badge
                variant={activeProviderInfo.ok ? "ok" : "destructive"}
                className="text-[0.59375rem]"
              >
                {activeProviderInfo.ok ? "Ready" : "Unavailable"}
              </Badge>
            )}
          </div>

          <div className="space-y-2.5 text-xs">
            <div>
              <label className="mb-1 block text-[0.65625rem] font-medium text-muted-foreground">
                Provider
              </label>
              <select
                aria-label="Provider"
                value={provider}
                onChange={(e) => onProviderChange(e.target.value)}
                className="h-8 w-full rounded-md border border-input bg-deep px-2 text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
              >
                {providersList.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="mb-1 block text-[0.65625rem] font-medium text-muted-foreground">
                Model
              </label>
              <select
                aria-label="Model"
                value={hasModelInList ? model : "__custom__"}
                onChange={(e) => {
                  if (e.target.value !== "__custom__") {
                    onModelChange(e.target.value);
                  }
                }}
                className="h-8 w-full rounded-md border border-input bg-deep px-2 text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
              >
                {modelOptions.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
                {!hasModelInList && (
                  <option value="__custom__">{model ? `${model} (custom)` : "Custom..."}</option>
                )}
              </select>
              <Input
                aria-label="Custom Model"
                value={model}
                onChange={(e) => onModelChange(e.target.value)}
                placeholder="Or enter custom model ID..."
                className="mt-1.5 h-7 font-mono text-[0.6875rem]"
              />
            </div>

            <div>
              <label className="mb-1 block text-[0.65625rem] font-medium text-muted-foreground">
                Reasoning Effort
              </label>
              <select
                aria-label="Reasoning Effort"
                value={reasoningEffort}
                onChange={(e) => onReasoningEffortChange(e.target.value)}
                className="h-8 w-full rounded-md border border-input bg-deep px-2 text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
              >
                <option value="default">Default</option>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
              </select>
            </div>

            {activeProviderInfo?.error && (
              <div className="rounded border border-rose-500/40 bg-rose-950/25 px-2 py-1.5 text-[0.65625rem] text-rose-300">
                {activeProviderInfo.error}
              </div>
            )}

            <div className="flex items-center justify-end pt-1">
              <Button
                type="button"
                variant="secondary"
                size="xs"
                disabled={loading}
                onClick={() => void onRefreshModels()}
                className="gap-1.5"
              >
                <RefreshCw className={cn("h-3 w-3", loading && "animate-spin")} />
                Refresh Models
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
