import { useEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, ShieldCheck, Wrench } from "lucide-react";
import {
  FALLBACK_TOOL_CATALOG,
  groupToolsByIntegration,
} from "../../lib/toolCatalog";
import { cn } from "../../lib/utils";
import type { ChatToolConfig, ToolDefinition } from "../../types";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";

interface SuiteSummary {
  id: string;
  label: string;
  enabled: number;
  total: number;
}

export function summarizeToolSuites(
  config: ChatToolConfig,
  catalog: ToolDefinition[] = FALLBACK_TOOL_CATALOG,
): {
  suites: SuiteSummary[];
  activeSuites: number;
  totalSuites: number;
  enabledTools: number;
  totalTools: number;
} {
  const enabledSet = new Set((config.enabled_tools ?? []).map((t) => t.toLowerCase()));
  const disabledSet = new Set((config.disabled_tools ?? []).map((t) => t.toLowerCase()));

  const isActive = (name: string): boolean => {
    if (!config.tools_enabled) return false;
    const lc = name.toLowerCase();
    if (config.mode === "custom") return enabledSet.has(lc);
    return !disabledSet.has(lc);
  };

  const suites: SuiteSummary[] = [];
  let enabledTools = 0;

  for (const group of groupToolsByIntegration(catalog)) {
    let enabled = 0;
    for (const tool of group.tools) {
      if (isActive(tool.name)) {
        enabled += 1;
        enabledTools += 1;
      }
    }
    suites.push({
      id: group.id,
      label: group.label,
      enabled,
      total: group.tools.length,
    });
  }

  const activeSuites = suites.filter((s) => s.enabled > 0).length;

  return {
    suites,
    activeSuites,
    totalSuites: suites.length,
    enabledTools,
    totalTools: catalog.length,
  };
}

interface ChatToolsSummaryButtonProps {
  config: ChatToolConfig;
  catalog?: ToolDefinition[];
  onOpenPicker: () => void;
}

export function ChatToolsSummaryButton({
  config,
  catalog = FALLBACK_TOOL_CATALOG,
  onOpenPicker,
}: ChatToolsSummaryButtonProps) {
  const [pinnedOpen, setPinnedOpen] = useState(false);
  const [hovered, setHovered] = useState(false);
  const [dismissedWhileHovered, setDismissedWhileHovered] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  const summary = useMemo(() => summarizeToolSuites(config, catalog), [config, catalog]);
  const popoverVisible = pinnedOpen || (hovered && !dismissedWhileHovered);

  useEffect(() => {
    if (!popoverVisible) return;
    const handlePointerDown = (e: PointerEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setPinnedOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setPinnedOpen(false);
        setDismissedWhileHovered(true);
      }
    };
    window.addEventListener("pointerdown", handlePointerDown);
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("pointerdown", handlePointerDown);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [popoverVisible]);

  const suiteLabel = summary.activeSuites === 1 ? "Suite" : "Suites";
  const buttonText =
    summary.enabledTools === 0
      ? "Ask-Only · 0 Tools"
      : summary.enabledTools === summary.totalTools
        ? `${summary.activeSuites} ${suiteLabel} · ${summary.enabledTools} Tools`
        : `${summary.activeSuites} ${suiteLabel} · ${summary.enabledTools}/${summary.totalTools} Tools`;

  return (
    <div
      ref={rootRef}
      className="relative inline-flex items-center"
      onMouseEnter={() => {
        setDismissedWhileHovered(false);
        setHovered(true);
      }}
      onMouseLeave={() => {
        setHovered(false);
        setDismissedWhileHovered(false);
      }}
    >
      <div
        className={cn(
          "inline-flex h-7 items-center overflow-hidden rounded-md border transition-colors",
          summary.enabledTools === 0
            ? "border-destructive/60 bg-destructive-bg text-destructive-bright"
            : "border-border bg-deep/90 text-foreground hover:border-border-strong",
        )}
      >
        <button
          type="button"
          aria-label="Chat Tools"
          onClick={() => {
            setPinnedOpen(false);
            setHovered(false);
            onOpenPicker();
          }}
          title="Configure enabled SOC tool suites for this chat"
          className="inline-flex h-full items-center gap-1.5 px-2 text-[0.6875rem] font-medium transition-colors hover:bg-accent/60 hover:text-bright"
        >
          <Wrench className="h-3 w-3 shrink-0 text-cyan-bright" aria-hidden="true" />
          <span className="whitespace-nowrap">{buttonText}</span>
        </button>
        <button
          type="button"
          aria-label="Preview Tool Suites"
          aria-expanded={popoverVisible}
          onClick={() => {
            setDismissedWhileHovered(false);
            setPinnedOpen((v) => !v);
          }}
          title="Preview enabled tool suites"
          className="inline-flex h-full min-w-[24px] items-center justify-center border-l border-border/60 px-1 text-dim transition-colors hover:bg-accent/60 hover:text-bright"
        >
          <ChevronDown className="h-3 w-3" aria-hidden="true" />
        </button>
      </div>

      {popoverVisible && (
        <div
          role="region"
          aria-label="Enabled Tool Suites"
          className="sl-popover absolute bottom-full left-0 z-50 mb-2 w-72 max-w-[calc(100vw-24px)] rounded-xl border border-border-strong bg-popover p-3 text-xs text-popover-foreground shadow-2xl"
        >
          <div className="mb-2 flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold text-bright">
              <ShieldCheck className="h-3.5 w-3.5 text-cyan-bright" />
              <span>Read-Only Tool Suites</span>
            </div>
            <Badge variant={summary.enabledTools === 0 ? "destructive" : "cyan"} className="font-mono text-[0.59375rem]">
              {summary.enabledTools}/{summary.totalTools}
            </Badge>
          </div>

          <div className="max-h-52 space-y-1 overflow-y-auto pr-0.5">
            {summary.suites.map((suite) => (
              <div
                key={suite.id}
                className={cn(
                  "flex items-center justify-between gap-2 rounded px-1.5 py-1 text-[0.6875rem]",
                  suite.enabled > 0 ? "text-foreground" : "text-dim opacity-65",
                )}
              >
                <span className="truncate">{suite.label}</span>
                <span
                  className={cn(
                    "shrink-0 font-mono text-[0.625rem]",
                    suite.enabled === suite.total
                      ? "text-cyan-bright"
                      : suite.enabled > 0
                        ? "text-warn-bright"
                        : "text-dim",
                  )}
                >
                  {suite.enabled}/{suite.total}
                </span>
              </div>
            ))}
          </div>

          <div className="mt-2.5 flex items-center justify-between border-t border-border pt-2">
            <span className="text-[0.625rem] text-dim">
              {summary.activeSuites} of {summary.totalSuites} suites active
            </span>
            <Button
              type="button"
              size="xs"
              variant="cyan"
              onClick={() => {
                setPinnedOpen(false);
                setHovered(false);
                onOpenPicker();
              }}
            >
              Configure...
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
