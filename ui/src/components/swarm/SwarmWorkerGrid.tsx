import { useRef, useState } from "react";
import { ChevronDown, ChevronRight, Clock, Compass, SplitSquareHorizontal, Square } from "lucide-react";
import { ChatMarkdown } from "../chat/ChatMarkdown";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card } from "../ui/card";
import { Input } from "../ui/input";
import type { SwarmWorkerState } from "../../types";

export interface SwarmWorkerGridProps {
  missionId: string;
  workers: SwarmWorkerState[];
  canOperate: boolean;
  onSteerWorker: (missionId: string, workerRole: string, instruction: string) => Promise<void>;
  onStopMission: (missionId: string) => Promise<void>;
}

export function SwarmWorkerGrid({
  missionId,
  workers,
  canOperate,
  onSteerWorker,
  onStopMission,
}: SwarmWorkerGridProps) {
  const steerDialogRef = useRef<HTMLDialogElement | null>(null);
  const [steerTarget, setSteerTarget] = useState<SwarmWorkerState | null>(null);
  const [instruction, setInstruction] = useState("");
  const [steerBusy, setSteerBusy] = useState(false);
  const [openThinking, setOpenThinking] = useState<Record<string, boolean>>({});
  const [expandedOutputs, setExpandedOutputs] = useState<Record<string, boolean>>({});

  function openSteer(worker: SwarmWorkerState) {
    setSteerTarget(worker);
    setInstruction("");
    steerDialogRef.current?.showModal();
  }

  async function submitSteer(e: React.FormEvent) {
    e.preventDefault();
    if (!steerTarget || !instruction.trim()) return;
    setSteerBusy(true);
    try {
      await onSteerWorker(missionId, steerTarget.role, instruction.trim());
      steerDialogRef.current?.close();
    } finally {
      setSteerBusy(false);
    }
  }

  if (workers.length === 0) {
    return (
      <Card className="border-border/60 bg-card p-6 text-center text-xs text-muted-foreground">
        No active workers yet. Launch a Swarm mission or select a completed mission to inspect worker lanes.
      </Card>
    );
  }

  return (
    <>
      <div className="swarm-worker-grid" data-testid="swarm-worker-grid">
        {workers.map((w) => {
          const thinkingOpen = Boolean(openThinking[w.id]);
          const statusVariant =
            w.status === "completed"
              ? "ok"
              : w.status === "running"
                ? "cyan"
                : w.status === "aborted" || w.status === "error"
                  ? "destructive"
                  : "secondary";

          return (
            <Card
              key={w.id}
              data-testid={`swarm-worker-card-${w.role}`}
              className="flex flex-col justify-between gap-2.5 border-border/70 bg-card p-3.5"
            >
              <div className="space-y-2">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="text-xs font-bold text-bright">{w.name}</div>
                    <div className="font-mono text-[10.5px] text-cyan-bright">
                      {w.provider ? `${w.provider} / ${w.model_id}` : w.model_id}
                    </div>
                  </div>
                  <div className="flex flex-col items-end gap-1">
                    <Badge variant={statusVariant}>{w.status}</Badge>
                    {typeof w.latency_ms === "number" && (
                      <span className="inline-flex items-center gap-1 font-mono text-[10px] text-muted-foreground">
                        <Clock className="h-2.5 w-2.5" aria-hidden="true" />
                        {w.latency_ms}ms
                      </span>
                    )}
                  </div>
                </div>

                {w.bisection_window && (
                  <Badge
                    variant="purple"
                    data-testid="adaptive-search-bisection-badge"
                    className="gap-1 text-[10px]"
                  >
                    <SplitSquareHorizontal className="h-3 w-3" aria-hidden="true" />
                    adaptive_search: {w.bisection_window}
                  </Badge>
                )}

                <p className="text-[11px] text-muted-foreground">{w.task_summary}</p>
                {w.output_summary && (() => {
                  const isLong = w.output_summary.length > 360;
                  const isExpanded = Boolean(expandedOutputs[w.id]);
                  return (
                    <div className="rounded border border-border/50 bg-surface px-2.5 py-2 text-xs text-foreground">
                      <div className={isLong && !isExpanded ? "max-h-40 overflow-hidden" : undefined}>
                        <ChatMarkdown content={w.output_summary} />
                      </div>
                      {isLong && (
                        <button
                          type="button"
                          onClick={() =>
                            setExpandedOutputs((prev) => ({ ...prev, [w.id]: !prev[w.id] }))
                          }
                          className="mt-1.5 text-[10.5px] font-medium text-cyan-bright hover:underline"
                        >
                          {isExpanded ? "Show less" : "Show full output"}
                        </button>
                      )}
                    </div>
                  );
                })()}

                {w.thinking_text && (
                  <div className="rounded border border-border/50 bg-deep/60">
                    <button
                      type="button"
                      onClick={() =>
                        setOpenThinking((prev) => ({ ...prev, [w.id]: !prev[w.id] }))
                      }
                      aria-expanded={thinkingOpen}
                      className="flex w-full items-center gap-1.5 px-2.5 py-1 text-left text-[10.5px] font-medium text-muted-foreground hover:text-bright"
                    >
                      {thinkingOpen ? (
                        <ChevronDown className="h-3 w-3" aria-hidden="true" />
                      ) : (
                        <ChevronRight className="h-3 w-3" aria-hidden="true" />
                      )}
                      Thinking Stream (reasoning_content)
                    </button>
                    {thinkingOpen && (
                      <div className="border-t border-border/40 px-2.5 py-1.5 font-mono text-[10.5px] text-muted-foreground">
                        {w.thinking_text}
                      </div>
                    )}
                  </div>
                )}
              </div>

              <div className="flex items-center justify-end gap-1.5 border-t border-border/40 pt-2">
                <Button
                  type="button"
                  variant="secondary"
                  size="xs"
                  disabled={!canOperate}
                  onClick={() => openSteer(w)}
                  data-testid={`steer-worker-${w.role}`}
                  className="gap-1"
                >
                  <Compass className="h-3 w-3" aria-hidden="true" />
                  Steer
                </Button>
                {w.status === "running" && (
                  <Button
                    type="button"
                    variant="destructive"
                    size="xs"
                    disabled={!canOperate}
                    onClick={() => void onStopMission(missionId)}
                    className="gap-1"
                  >
                    <Square className="h-3 w-3" aria-hidden="true" />
                    Stop
                  </Button>
                )}
              </div>
            </Card>
          );
        })}
      </div>

      <dialog
        ref={steerDialogRef}
        aria-labelledby="steer-worker-dialog-title"
        className="sl-native-dialog w-full max-w-md rounded-lg border border-border-strong bg-card p-5 text-foreground shadow-2xl"
      >
        <form onSubmit={(e) => void submitSteer(e)} className="space-y-3">
          <h3 id="steer-worker-dialog-title" className="text-sm font-bold text-bright">
            Steer Worker {steerTarget?.name ?? ""}
          </h3>
          <p className="text-xs text-muted-foreground">
            Inject a course-correction instruction into{" "}
            <code className="font-mono text-cyan-bright">{steerTarget?.model_id}</code>.
          </p>
          <label className="block space-y-1">
            <span className="text-xs font-medium text-bright">Steering Instruction</span>
            <Input
              value={instruction}
              onChange={(e) => setInstruction(e.target.value)}
              placeholder="e.g. Narrow Splunk lookback to 2h and focus on WS-FIN-042.example.com"
              className="text-xs"
            />
          </label>
          <div className="flex justify-end gap-2 pt-1">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => steerDialogRef.current?.close()}
            >
              Cancel
            </Button>
            <Button type="submit" variant="default" size="sm" disabled={steerBusy || !instruction.trim()}>
              {steerBusy ? "Sending..." : "Send Steer"}
            </Button>
          </div>
        </form>
      </dialog>
    </>
  );
}
