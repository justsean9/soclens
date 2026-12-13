import { useState } from "react";
import { Square, X } from "lucide-react";
import { cn } from "../../lib/utils";
import type { ActiveRunInfo, ViewId } from "../../types";
import { Button } from "../ui/button";

export interface ActiveRunsPopoverProps {
  id: string;
  activeRuns: ActiveRunInfo[];
  direction: "down" | "up";
  align?: "left" | "right";
  onClose: () => void;
  onStopRun: (runId: string) => void | Promise<void>;
  onJumpToRun?: (run: ActiveRunInfo) => void;
  onSelectView: (v: ViewId) => void;
}

export function ActiveRunsPopover({
  id,
  activeRuns,
  direction,
  align = "right",
  onClose,
  onStopRun,
  onJumpToRun,
  onSelectView,
}: ActiveRunsPopoverProps) {
  const [stoppingRunIds, setStoppingRunIds] = useState<ReadonlySet<string>>(() => new Set());

  async function handleStopClick(runId: string) {
    setStoppingRunIds((prev) => {
      const next = new Set(prev);
      next.add(runId);
      return next;
    });
    try {
      await onStopRun(runId);
    } catch {
      /* App-level status banner reports IPC stop errors */
    } finally {
      setStoppingRunIds((prev) => {
        if (!prev.has(runId)) return prev;
        const next = new Set(prev);
        next.delete(runId);
        return next;
      });
    }
  }

  return (
    <div
      id={id}
      role="dialog"
      aria-label="Active AI Sessions"
      className={cn(
        "sl-popover absolute z-50 flex w-80 max-w-[calc(100vw-24px)] flex-col gap-2 rounded-lg border border-cyan/60 bg-popover p-2.5 shadow-2xl",
        direction === "down" ? "top-full mt-1.5" : "bottom-full mb-1.5",
        align === "right" ? "right-0" : "left-0",
      )}
    >
      <div className="flex items-center justify-between text-[0.71875rem] font-bold text-bright">
        <span>Running AI Sessions ({activeRuns.length})</span>
        <div className="flex items-center gap-1.5">
          <span className="font-mono text-[0.625rem] text-dim">Native IPC</span>
          <Button
            type="button"
            variant="ghost"
            size="xs"
            aria-label="Close active AI sessions"
            className="h-6 w-6 px-0"
            onClick={onClose}
          >
            <X className="h-3 w-3" aria-hidden="true" />
          </Button>
        </div>
      </div>
      <div className="flex max-h-64 flex-col gap-1.5 overflow-y-auto">
        {activeRuns.map((run) => {
          const isStopping = stoppingRunIds.has(run.run_id);
          const scopeLabel = run.scope_type === "queue" ? "Queue" : "Hunt";
          return (
            <div
              key={run.run_id}
              className="flex flex-col gap-1.5 rounded border border-border bg-deep p-2"
            >
              <div className="flex items-center justify-between gap-2 text-[0.6875rem]">
                <strong className="truncate text-bright">
                  {scopeLabel}: {run.scope_id}
                </strong>
                <span className="font-mono text-[0.625rem] text-cyan-bright">
                  {run.analyst}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="truncate font-mono text-[0.625rem] text-dim">
                  {run.run_id.slice(0, 12)}
                  {run.sub_id && run.sub_id !== "default" ? ` • ${run.sub_id}` : ""}
                </span>
                <div className="flex items-center gap-1">
                  <Button
                    type="button"
                    variant="cyan"
                    size="xs"
                    onClick={() => {
                      onClose();
                      if (onJumpToRun) {
                        onJumpToRun(run);
                      } else {
                        onSelectView(run.scope_type === "queue" ? "queue-chat" : "free-chat");
                      }
                    }}
                  >
                    Open →
                  </Button>
                  <Button
                    type="button"
                    variant="destructive"
                    size="xs"
                    className="sl-btn-danger"
                    disabled={isStopping}
                    onClick={() => void handleStopClick(run.run_id)}
                  >
                    <Square className="h-2.5 w-2.5 fill-current" aria-hidden="true" />
                    {isStopping ? "Stopping…" : "Stop"}
                  </Button>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
