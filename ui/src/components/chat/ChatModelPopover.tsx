import { useEffect, useId, useRef, useState } from "react";
import { ChevronDown, RefreshCw } from "lucide-react";
import { cn } from "../../lib/utils";
import type { AiModelsCatalog } from "../../types";
import { getAiProviderShortLabel } from "../../views/settings/aiProviderConfig";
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
  align?: "left" | "right";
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
  align = "right",
}: ChatModelPopoverProps) {
  const [open, setOpen] = useState(false);
  const [refreshError, setRefreshError] = useState("");
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const dialogId = useId();
  const providerId = useId();
  const modelId = useId();
  const effortId = useId();

  useEffect(() => {
    if (!open) return;
    const handlePointerDown = (e: PointerEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setOpen(false);
        triggerRef.current?.focus();
      }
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
  const isDefaultModel = !model || model === "__auto__";
  const hasModelInList = !isDefaultModel && modelOptions.includes(model);
  const isHealthy = Boolean(
    activeProviderInfo &&
      activeProviderInfo.ok &&
      !activeProviderInfo.error &&
      (activeProviderInfo.models.length > 0 || Boolean(catalog?.provider_defaults?.[provider])),
  );

  const normalizedEffort = !reasoningEffort || reasoningEffort === "auto" ? "default" : reasoningEffort;

  return (
    <div ref={rootRef} className="relative inline-flex">
      <button
        ref={triggerRef}
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        aria-haspopup="dialog"
        aria-controls={open ? dialogId : undefined}
        aria-label="Model and reasoning settings"
        className={cn(
          "inline-flex items-center gap-1.5 rounded-full border border-border-strong/70 bg-deep/90 font-mono text-foreground transition-colors hover:border-accent-brand hover:text-bright focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          compact ? "h-6 px-2 text-[0.65625rem]" : "h-7 px-2.5 text-[0.6875rem]",
        )}
      >
        <span
          aria-hidden="true"
          className={cn(
            "h-1.5 w-1.5 shrink-0 rounded-full",
            isHealthy ? "bg-ok" : "bg-warn",
          )}
        />
        <span className="max-w-[180px] truncate">
          {getAiProviderShortLabel(provider || "openai")} · {!isDefaultModel ? model : "default"}
        </span>
        {normalizedEffort !== "default" && (
          <span className="rounded bg-card px-1 text-[0.59375rem] uppercase text-dim">
            {normalizedEffort}
          </span>
        )}
        <ChevronDown className="h-3 w-3 shrink-0 opacity-70" aria-hidden="true" />
      </button>

      {open && (
        <div
          id={dialogId}
          role="dialog"
          aria-label="Model Configuration"
          className={cn(
            "sl-popover absolute bottom-full z-50 mb-2 w-72 max-w-[calc(100vw-24px)] rounded-xl border border-border-strong bg-popover p-3 text-popover-foreground shadow-2xl",
            align === "left" ? "left-0" : "right-0",
          )}
        >
          <div className="mb-2.5 flex items-center justify-between">
            <span className="text-xs font-semibold text-bright">Model & Reasoning</span>
            <Badge
              variant={isHealthy ? "ok" : activeProviderInfo || catalog ? "destructive" : "secondary"}
              className="text-[0.59375rem]"
            >
              {isHealthy ? "Ready" : activeProviderInfo || catalog ? "Unavailable" : "Unverified"}
            </Badge>
          </div>

          <div className="space-y-2.5 text-xs">
            <div>
              <label htmlFor={providerId} className="mb-1 block text-[0.65625rem] font-medium text-muted-foreground">
                Provider
              </label>
              <select
                id={providerId}
                aria-label="Provider"
                value={provider}
                onChange={(e) => onProviderChange(e.target.value)}
                className="h-8 w-full rounded-md border border-input bg-deep px-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {providersList.map((p) => (
                  <option key={p} value={p}>
                    {p === "ollama" ? `${getAiProviderShortLabel(p)} (ollama)` : getAiProviderShortLabel(p)}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor={modelId} className="mb-1 block text-[0.65625rem] font-medium text-muted-foreground">
                Model
              </label>
              <select
                id={modelId}
                aria-label="Model"
                value={isDefaultModel ? "__auto__" : hasModelInList ? model : "__custom__"}
                onChange={(e) => {
                  if (e.target.value === "__auto__") {
                    onModelChange("");
                  } else if (e.target.value !== "__custom__") {
                    onModelChange(e.target.value);
                  }
                }}
                className="h-8 w-full rounded-md border border-input bg-deep px-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <option value="__auto__">Auto / Default</option>
                {modelOptions.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
                {!isDefaultModel && !hasModelInList && (
                  <option value="__custom__">{`${model} (custom)`}</option>
                )}
              </select>
              <Input
                aria-label="Custom Model"
                value={isDefaultModel ? "" : model}
                onChange={(e) => onModelChange(e.target.value)}
                placeholder="Or enter custom model ID..."
                className="mt-1.5 h-7 font-mono text-[0.6875rem]"
              />
            </div>

            <div>
              <label htmlFor={effortId} className="mb-1 block text-[0.65625rem] font-medium text-muted-foreground">
                Reasoning Effort
              </label>
              <select
                id={effortId}
                aria-label="Reasoning Effort"
                value={normalizedEffort}
                onChange={(e) => onReasoningEffortChange(e.target.value)}
                className="h-8 w-full rounded-md border border-input bg-deep px-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <option value="default">Default</option>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
              </select>
            </div>

            {(activeProviderInfo?.error || refreshError) && (
              <div role="alert" className="rounded border border-destructive/50 bg-destructive-bg px-2 py-1.5 text-[0.65625rem] text-destructive-bright">
                {refreshError || activeProviderInfo?.error}
              </div>
            )}

            <div className="flex items-center justify-end pt-1">
              <Button
                type="button"
                variant="secondary"
                size="xs"
                disabled={loading}
                onClick={() => {
                  setRefreshError("");
                  void Promise.resolve(onRefreshModels()).catch((err) => setRefreshError(String(err)));
                }}
                className="gap-1.5"
              >
                <RefreshCw className={cn("h-3 w-3", loading && "animate-spin")} aria-hidden="true" />
                Refresh Models
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
