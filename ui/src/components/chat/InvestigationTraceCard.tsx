import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle, CheckCircle2, ChevronRight, Clock, Database, Globe, Search, Shield, ShieldOff, Wrench,
} from "lucide-react";
import { cn } from "../../lib/utils";
import type { ToolTrace } from "../../types";
import { Badge } from "../ui/badge";

export interface InvestigationTraceCardProps {
  thinking: string[];
  tools: ToolTrace[];
  showThinking?: boolean;
  showTools?: boolean;
  stepsExpanded?: boolean;
  isStreaming?: boolean;
  startedAt?: string | number;
}

function formatDurationMs(totalMs: number): string {
  if (!Number.isFinite(totalMs) || totalMs <= 0) return "0ms";
  if (totalMs < 1000) return `${Math.round(totalMs)}ms`;
  const secs = totalMs / 1000;
  if (secs < 60) return `${secs.toFixed(1)}s`;
  return `${Math.floor(secs / 60)}m ${String(Math.round(secs % 60)).padStart(2, "0")}s`;
}

function formatElapsedSeconds(secs: number): string {
  const safe = Math.max(0, Math.floor(secs));
  return safe < 60 ? `${safe}s` : `${Math.floor(safe / 60)}m ${String(safe % 60).padStart(2, "0")}s`;
}

function resolveToolIcon(toolName: string) {
  const lc = toolName.toLowerCase();
  if (lc.includes("splunk") || lc.includes("search") || lc.includes("query")) return Search;
  if (lc.includes("osint") || lc.includes("rf_") || lc.includes("lookup")) return Globe;
  if (lc.includes("local_") || lc.includes("db") || lc.includes("knowledge")) return Database;
  if (lc.includes("s1_") || lc.includes("sigma") || lc.includes("guard")) return Shield;
  return Wrench;
}

function normalizeToolStatus(status: string): "ok" | "error" | "blocked" | "other" {
  const lc = (status || "").toLowerCase();
  if (lc === "ok" || lc === "success" || lc === "completed") return "ok";
  if (lc === "blocked" || lc === "denied") return "blocked";
  if (lc === "error" || lc === "failed") return "error";
  return "other";
}

export function InvestigationTraceCard({
  thinking,
  tools,
  showThinking = true,
  showTools = true,
  stepsExpanded = false,
  isStreaming = false,
  startedAt,
}: InvestigationTraceCardProps) {
  const visibleThinking = showThinking ? thinking : [];
  const visibleTools = showTools ? tools : [];
  const defaultOpen = isStreaming || stepsExpanded;

  const [open, setOpen] = useState(defaultOpen);
  const userToggledRef = useRef(false);
  const mountStartRef = useRef<number>(
    typeof startedAt === "number"
      ? startedAt
      : typeof startedAt === "string" && !Number.isNaN(Date.parse(startedAt))
        ? Date.parse(startedAt)
        : Date.now(),
  );
  const [elapsedSec, setElapsedSec] = useState<number>(() =>
    Math.max(0, Math.floor((Date.now() - mountStartRef.current) / 1000)),
  );

  useEffect(() => {
    if (!userToggledRef.current) setOpen(defaultOpen);
  }, [defaultOpen]);

  useEffect(() => {
    if (!isStreaming) return;
    const tick = () => setElapsedSec(Math.max(0, Math.floor((Date.now() - mountStartRef.current) / 1000)));
    tick();
    const id = window.setInterval(tick, 1000);
    return () => window.clearInterval(id);
  }, [isStreaming]);

  const totalToolMs = useMemo(
    () => visibleTools.reduce((acc, tc) => acc + (Number(tc.duration_ms) || 0), 0),
    [visibleTools],
  );

  if (visibleThinking.length === 0 && visibleTools.length === 0) return null;

  const stepCount = visibleThinking.length;
  const toolCount = visibleTools.length;
  const summarySegments: string[] = [];
  if (isStreaming) {
    summarySegments.push(stepCount > 0 ? `Investigating · Step ${stepCount}` : "Investigating");
    if (toolCount > 0) summarySegments.push(`${toolCount} ${toolCount === 1 ? "tool call" : "tool calls"}`);
  } else {
    summarySegments.push("Completed");
    if (stepCount > 0) summarySegments.push(`${stepCount} ${stepCount === 1 ? "reasoning step" : "reasoning steps"}`);
    if (toolCount > 0) summarySegments.push(`${toolCount} ${toolCount === 1 ? "tool call" : "tool calls"}`);
  }

  return (
    <div
      data-testid="investigation-trace-card"
      data-streaming={isStreaming ? "true" : "false"}
      className={cn(
        "mb-2.5 overflow-hidden rounded-xl border text-[0.6875rem] transition-colors",
        isStreaming ? "border-cyan/45 bg-deep/85 shadow-sm" : "border-border/75 bg-deep/70",
      )}
    >
      <button
        type="button"
        aria-expanded={open}
        onClick={() => {
          userToggledRef.current = true;
          setOpen((prev) => !prev);
        }}
        className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left transition-colors hover:bg-accent/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        <div className="flex min-w-0 items-center gap-2">
          <ChevronRight
            className={cn("h-3.5 w-3.5 shrink-0 text-dim transition-transform", open && "rotate-90 text-bright")}
            aria-hidden="true"
          />
          {isStreaming ? (
            <span className="h-2 w-2 shrink-0 animate-pulse rounded-full bg-cyan-bright" aria-hidden="true" />
          ) : (
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-ok-bright" aria-hidden="true" />
          )}
          <span className="truncate font-medium text-bright">{summarySegments.join(" · ")}</span>
        </div>

        <div className="flex shrink-0 items-center gap-2 font-mono text-[0.625rem] text-muted-foreground">
          {isStreaming ? (
            <span
              data-testid="trace-elapsed-timer"
              className="inline-flex items-center gap-1 rounded-full border border-cyan/40 bg-cyan-bg/50 px-1.5 py-0.5 text-cyan-bright tabular-nums"
            >
              <Clock className="h-2.5 w-2.5" aria-hidden="true" />
              {formatElapsedSeconds(elapsedSec)}
            </span>
          ) : (
            totalToolMs > 0 && (
              <span data-testid="trace-total-duration" className="inline-flex items-center gap-1 text-dim tabular-nums">
                <Clock className="h-2.5 w-2.5" aria-hidden="true" />
                {formatDurationMs(totalToolMs)}
              </span>
            )
          )}
        </div>
      </button>

      {isStreaming && (
        <div
          role="progressbar"
          aria-label="Investigation progress"
          aria-valuetext={summarySegments.join(" · ")}
          className="h-1 w-full overflow-hidden bg-bar/80"
        >
          <div className="h-full w-2/5 animate-pulse rounded-r-full bg-gradient-to-r from-cyan/60 via-cyan-bright to-accent-bright" />
        </div>
      )}

      {open && (
        <div className="space-y-3 border-t border-border/60 px-3 py-2.5">
          {visibleThinking.length > 0 && (
            <ol aria-label="Reasoning steps" className="relative ml-2 space-y-2 border-l border-border-strong/70 pl-4">
              {visibleThinking.map((step, idx) => (
                <li key={idx} className="relative leading-relaxed text-muted-foreground">
                  <span
                    aria-hidden="true"
                    className="absolute -left-[25px] top-0.5 flex h-4 w-4 items-center justify-center rounded-full border border-border-strong bg-card font-mono text-[0.5625rem] font-semibold text-bright tabular-nums"
                  >
                    {idx + 1}
                  </span>
                  <span className="break-words text-foreground/90">{step}</span>
                </li>
              ))}
            </ol>
          )}

          {visibleTools.length > 0 && (
            <div className="space-y-1.5" aria-label="Tool calls">
              {visibleTools.map((tc, idx) => {
                const Icon = resolveToolIcon(tc.tool_name);
                const statusKind = normalizeToolStatus(tc.status);
                return (
                  <div
                    key={`${tc.tool_name}-${idx}`}
                    data-testid="trace-tool-pill"
                    className={cn(
                      "flex flex-wrap items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 text-[0.65625rem]",
                      statusKind === "error" || statusKind === "blocked"
                        ? "border-destructive/45 bg-destructive-bg/40"
                        : "border-border/75 bg-card/75",
                    )}
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-1.5">
                      <Icon className="h-3 w-3 shrink-0 text-cyan-bright" aria-hidden="true" />
                      <span className="shrink-0 font-mono font-semibold text-bright">{tc.tool_name}</span>
                      {tc.summary && (
                        <span className="min-w-0 truncate text-muted-foreground" title={tc.summary}>
                          {tc.summary}
                        </span>
                      )}
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <Badge
                        variant={statusKind === "error" || statusKind === "blocked" ? "destructive" : statusKind === "ok" ? "ok" : "secondary"}
                        className="gap-0.5 px-1.5 py-0 font-mono text-[0.5625rem] uppercase"
                      >
                        {statusKind === "blocked" ? (
                          <ShieldOff className="h-2.5 w-2.5" aria-hidden="true" />
                        ) : statusKind === "error" ? (
                          <AlertCircle className="h-2.5 w-2.5" aria-hidden="true" />
                        ) : null}
                        {tc.status || "ok"}
                      </Badge>
                      <span className="font-mono text-[0.625rem] text-dim tabular-nums">{tc.duration_ms}ms</span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
