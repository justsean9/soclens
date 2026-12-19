import { useMemo } from "react";
import { Clock, Cpu, GitBranch, Scale, Wrench } from "lucide-react";
import { ChatMarkdown } from "../chat/ChatMarkdown";
import { Badge } from "../ui/badge";
import { Card } from "../ui/card";
import type { SwarmHypothesis, SwarmMission, SwarmTaskNode } from "../../types";

export interface SwarmHypothesisDagPanelProps {
  mission: SwarmMission | null;
  hypotheses: SwarmHypothesis[];
  tasks: SwarmTaskNode[];
}

function formatTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${Math.round(n / 1_000)}k`;
  return String(n);
}

function formatDuration(secs: number): string {
  const hrs = Math.floor(secs / 3600);
  const mins = Math.floor((secs % 3600) / 60);
  const rem = secs % 60;
  if (hrs > 0) return `${hrs}h ${mins}m`;
  if (mins > 0) return `${mins}m ${rem}s`;
  return `${rem}s`;
}

function hypothesisStatusVariant(status: string): "ok" | "destructive" | "warn" | "secondary" {
  if (status === "confirmed") return "ok";
  if (status === "refuted") return "destructive";
  if (status === "inconclusive") return "warn";
  return "secondary";
}

function taskStatusVariant(
  status: string,
): "ok" | "cyan" | "destructive" | "warn" | "secondary" {
  if (status === "completed") return "ok";
  if (status === "in_progress") return "cyan";
  if (status === "failed" || status === "cancelled") return "destructive";
  if (status === "blocked") return "warn";
  return "secondary";
}

export function SwarmHypothesisDagPanel({
  mission,
  hypotheses,
  tasks,
}: SwarmHypothesisDagPanelProps) {
  const phaseIndex = mission?.phase_index ?? 0;
  const maxPhases = mission?.max_phases ?? mission?.budget?.max_phases ?? 4;
  const budget = mission?.budget;
  const usage = mission?.usage;
  const phasePct = Math.min(100, Math.round((phaseIndex / Math.max(maxPhases, 1)) * 100));

  const taskTitleById = useMemo(() => {
    const map = new Map<string, string>();
    for (const t of tasks) map.set(t.id, t.title || t.id);
    return map;
  }, [tasks]);

  const sortedTasks = useMemo(
    () =>
      [...tasks].sort(
        (a, b) => a.phase_index - b.phase_index || a.created_at.localeCompare(b.created_at),
      ),
    [tasks],
  );

  return (
    <div
      data-testid="swarm-hypothesis-dag-panel"
      className="space-y-3"
    >
      <Card className="space-y-2.5 border-border/70 bg-card p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Badge variant="cyan" className="font-mono text-[11px]">
              Phase {phaseIndex}/{maxPhases}
            </Badge>
            <span className="text-xs font-semibold text-bright">
              Iterative Coordinator Progress
            </span>
          </div>
          {mission?.status && <Badge variant="secondary">{mission.status}</Badge>}
        </div>

        <div
          role="progressbar"
          aria-label="Mission phase progress"
          aria-valuenow={phaseIndex}
          aria-valuemin={0}
          aria-valuemax={Math.max(maxPhases, 1)}
          className="h-1.5 w-full overflow-hidden rounded-full bg-deep"
        >
          <div className="h-full rounded-full bg-cyan transition-all" style={{ width: `${phasePct}%` }} />
        </div>

        {budget && usage && (
          <div className="grid grid-cols-1 gap-2 pt-1 text-[11px] sm:grid-cols-3">
            <div className="flex items-center gap-1.5 rounded border border-border/60 bg-surface px-2.5 py-1.5">
              <Wrench className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
              <span className="text-muted-foreground">Tools:</span>
              <span className="ml-auto font-mono font-semibold text-bright">
                {usage.tool_calls_used}/{budget.max_total_tool_calls}
              </span>
            </div>
            <div className="flex items-center gap-1.5 rounded border border-border/60 bg-surface px-2.5 py-1.5">
              <Cpu className="h-3.5 w-3.5 text-purple" aria-hidden="true" />
              <span className="text-muted-foreground">Tokens:</span>
              <span className="ml-auto font-mono font-semibold text-bright">
                {formatTokens(usage.estimated_tokens_used)}/{formatTokens(budget.max_total_tokens)}
              </span>
            </div>
            <div className="flex items-center gap-1.5 rounded border border-border/60 bg-surface px-2.5 py-1.5">
              <Clock className="h-3.5 w-3.5 text-warn-bright" aria-hidden="true" />
              <span className="text-muted-foreground">Elapsed:</span>
              <span className="ml-auto font-mono font-semibold text-bright">
                {formatDuration(usage.elapsed_secs)}/{formatDuration(budget.max_wall_clock_secs)}
              </span>
            </div>
          </div>
        )}
      </Card>

      <Card className="space-y-2.5 border-border/70 bg-card p-3.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <Scale className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
            <h3 className="text-xs font-bold text-bright">Competing Hypotheses</h3>
          </div>
          <Badge variant="secondary">{hypotheses.length}</Badge>
        </div>

        {hypotheses.length === 0 ? (
          <p className="py-3 text-center text-xs text-muted-foreground">
            No competing hypotheses persisted yet. The coordinator creates attack and benign alternative hypotheses once planning begins.
          </p>
        ) : (
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
            {hypotheses.map((h, idx) => (
              <div
                key={h.id}
                data-testid={`swarm-hypothesis-${h.id}`}
                className={`space-y-2 rounded-md border border-border/70 bg-surface p-3 ${idx >= 6 ? "sl-contain-pane" : ""}`}
              >
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge variant={h.kind === "attack" ? "sevHigh" : "benign"}>{h.kind}</Badge>
                  <Badge variant={hypothesisStatusVariant(h.status)}>{h.status}</Badge>
                  <span className="ml-auto font-mono text-[10.5px] font-semibold text-bright">
                    {Math.round(h.confidence * 100)}%
                  </span>
                </div>
                <p className="text-xs font-medium text-bright">{h.statement}</p>
                <div className="flex flex-wrap gap-2 text-[10px] text-muted-foreground">
                  <span>Supporting: {h.supporting_evidence_ids.length}</span>
                  <span>Refuting: {h.refuting_evidence_ids.length}</span>
                </div>
                {h.verifier_note.trim() && (
                  <div className="rounded border border-border/50 bg-deep/60 p-2 text-[11px]">
                    <ChatMarkdown content={h.verifier_note} />
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </Card>

      <Card className="space-y-2.5 border-border/70 bg-card p-3.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <GitBranch className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
            <h3 className="text-xs font-bold text-bright">Task Dependency DAG</h3>
          </div>
          <Badge variant="secondary">{sortedTasks.length} tasks</Badge>
        </div>

        {sortedTasks.length === 0 ? (
          <p className="py-3 text-center text-xs text-muted-foreground">
            No DAG tasks scheduled yet.
          </p>
        ) : (
          <div className="space-y-2">
            {sortedTasks.map((task, idx) => (
              <div
                key={task.id}
                data-testid={`swarm-task-${task.id}`}
                className={`space-y-1.5 rounded-md border border-border/70 bg-surface p-3 ${idx >= 6 ? "sl-contain-pane" : ""}`}
              >
                <div className="flex flex-wrap items-center justify-between gap-1.5">
                  <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                    <Badge variant="outline" className="font-mono text-[10px]">
                      P{task.phase_index}
                    </Badge>
                    <span className="truncate text-xs font-semibold text-bright">{task.title}</span>
                    <span className="font-mono text-[10.5px] text-cyan-bright">
                      {task.worker_name || task.role}
                    </span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {task.retry_count > 0 && (
                      <Badge variant="warn" className="text-[10px]">
                        retry {task.retry_count}
                      </Badge>
                    )}
                    <Badge variant={taskStatusVariant(task.status)}>{task.status}</Badge>
                  </div>
                </div>

                {task.depends_on.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1 text-[10px] text-muted-foreground">
                    <span>Depends on:</span>
                    {task.depends_on.map((depId) => (
                      <span
                        key={depId}
                        className="rounded border border-border/60 bg-deep px-1.5 py-0.5 font-mono text-foreground"
                      >
                        {taskTitleById.get(depId) ?? depId}
                      </span>
                    ))}
                  </div>
                )}

                {task.target_entities.length > 0 && (
                  <div className="flex flex-wrap gap-1">
                    {task.target_entities.map((ent) => (
                      <span
                        key={ent}
                        className="rounded bg-accent/40 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground"
                      >
                        {ent}
                      </span>
                    ))}
                  </div>
                )}

                {task.result_summary.trim() && (
                  <div className="rounded border border-border/50 bg-deep/60 p-2 text-[11px]">
                    <ChatMarkdown content={task.result_summary} />
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
