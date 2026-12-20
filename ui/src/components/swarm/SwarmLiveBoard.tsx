import { useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowRight,
  ChevronDown,
  ChevronRight,
  Compass,
  Filter,
  Search,
  SplitSquareHorizontal,
} from "lucide-react";
import { ChatMarkdown } from "../chat/ChatMarkdown";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card } from "../ui/card";
import { Input } from "../ui/input";
import type { SwarmBoardEvent, SwarmRole, SwarmWorkerState } from "../../types";

export interface SwarmLiveBoardProps {
  missionId: string;
  events: SwarmBoardEvent[];
  workers: SwarmWorkerState[];
  isRunning: boolean;
  canOperate: boolean;
  onSteerWorker: (missionId: string, workerRole: string, instruction: string) => Promise<void>;
}

type KindFilter = "all" | "finding" | "verification" | "steer";

interface BoardFeedEntry {
  id: string;
  seq: number;
  author: string;
  recipient: string;
  role?: SwarmRole | null;
  eventKind: string;
  content: string;
  entities: string[];
  createdAt: string;
  latencyMs?: number;
  thinkingText?: string;
  bisectionWindow?: string;
}

const ROLE_AVATAR_STYLES: Record<string, { label: string; cls: string }> = {
  coordinator: { label: "CO", cls: "bg-cyan/20 text-cyan-bright border-cyan/40" },
  siem_hunter: { label: "SM", cls: "bg-blue-500/20 text-blue-300 border-blue-400/40" },
  edr_forensics: { label: "ED", cls: "bg-purple-500/20 text-purple-300 border-purple-400/40" },
  ti_osint: { label: "TI", cls: "bg-amber-500/20 text-amber-300 border-amber-400/40" },
  cloud_saas: { label: "CL", cls: "bg-sky-500/20 text-sky-300 border-sky-400/40" },
  sigma_engineer: { label: "SG", cls: "bg-indigo-500/20 text-indigo-300 border-indigo-400/40" },
  skeptic_verifier: { label: "SV", cls: "bg-ok/20 text-ok-bright border-ok/40" },
};

function formatBoardTime(iso: string): string {
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return "";
  return dt.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  });
}

function resolveRecipient(evtKind: string, role?: SwarmRole | null): string {
  if (evtKind === "brief") return "@all";
  if (evtKind === "steer") return role ? `@${role.replace(/_/g, "-")}` : "@coordinator";
  if (evtKind === "finding" || evtKind === "verification") return "@coordinator";
  return "@all";
}

export function SwarmLiveBoard({
  missionId,
  events,
  workers,
  isRunning,
  canOperate,
  onSteerWorker,
}: SwarmLiveBoardProps) {
  const [query, setQuery] = useState("");
  const [showFilters, setShowFilters] = useState(false);
  const [kindFilter, setKindFilter] = useState<KindFilter>("all");
  const [authorFilter, setAuthorFilter] = useState("");
  const [openThinking, setOpenThinking] = useState<Record<string, boolean>>({});
  const [expandedPosts, setExpandedPosts] = useState<Record<string, boolean>>({});

  const steerDialogRef = useRef<HTMLDialogElement | null>(null);
  const [steerRole, setSteerRole] = useState<string>("coordinator");
  const [steerLabel, setSteerLabel] = useState<string>("@coordinator");
  const [instruction, setInstruction] = useState("");
  const [steerBusy, setSteerBusy] = useState(false);
  const endRef = useRef<HTMLDivElement | null>(null);

  const workerByRole = useMemo(() => {
    const map = new Map<string, SwarmWorkerState>();
    for (const w of workers) {
      map.set(w.role, w);
    }
    return map;
  }, [workers]);

  const entries = useMemo<BoardFeedEntry[]>(() => {
    if (events.length > 0) {
      return events.map((evt, idx) => {
        const w = evt.role ? workerByRole.get(evt.role) : undefined;
        const entities = Array.from(
          new Set(evt.evidence.flatMap((ev) => ev.entities ?? [])),
        ).slice(0, 8);
        return {
          id: evt.id,
          seq: idx + 1,
          author: evt.author,
          recipient: resolveRecipient(evt.event_kind, evt.role),
          role: evt.role,
          eventKind: evt.event_kind,
          content: evt.content,
          entities,
          createdAt: evt.created_at,
          latencyMs: w?.latency_ms,
          thinkingText: w?.thinking_text,
          bisectionWindow:
            w?.bisection_window ?? evt.evidence.find((e) => e.bisection_window)?.bisection_window,
        };
      });
    }
    // Fallback for historical/mocked missions with workers-only summaries
    return workers
      .filter((w) => w.output_summary.trim().length > 0)
      .map((w, idx) => ({
        id: w.id,
        seq: idx + 1,
        author: w.name,
        recipient: "@coordinator",
        role: w.role,
        eventKind: w.role === "skeptic_verifier" ? "verification" : "finding",
        content: w.output_summary,
        entities: Array.from(
          new Set(w.evidence.flatMap((ev) => ev.entities ?? [])),
        ).slice(0, 8),
        createdAt: w.completed_at ?? w.updated_at,
        latencyMs: w.latency_ms,
        thinkingText: w.thinking_text,
        bisectionWindow: w.bisection_window,
      }));
  }, [events, workers, workerByRole]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return entries.filter((entry) => {
      if (kindFilter !== "all" && entry.eventKind !== kindFilter) return false;
      if (authorFilter && entry.author !== authorFilter) return false;
      if (
        q &&
        !entry.author.toLowerCase().includes(q) &&
        !entry.content.toLowerCase().includes(q) &&
        !entry.eventKind.toLowerCase().includes(q) &&
        !entry.entities.some((e) => e.toLowerCase().includes(q))
      ) {
        return false;
      }
      return true;
    });
  }, [entries, kindFilter, authorFilter, query]);

  const runningWorkers = useMemo(
    () => workers.filter((w) => w.status === "running"),
    [workers],
  );

  useEffect(() => {
    if (isRunning || entries.length > 0) {
      endRef.current?.scrollIntoView?.({ block: "end" });
    }
  }, [entries.length, runningWorkers.length, isRunning]);

  function openSteer(role: string, authorLabel: string) {
    setSteerRole(role);
    setSteerLabel(authorLabel);
    setInstruction("");
    steerDialogRef.current?.showModal();
  }

  async function submitSteer(e: React.FormEvent) {
    e.preventDefault();
    if (!missionId || !instruction.trim()) return;
    setSteerBusy(true);
    try {
      await onSteerWorker(missionId, steerRole, instruction.trim());
      steerDialogRef.current?.close();
    } finally {
      setSteerBusy(false);
    }
  }

  const seenSteerRoles = new Set<string>();
  let seenBisectionBadge = false;

  return (
    <>
      <Card
        data-testid="swarm-live-board"
        className="flex h-full min-h-[420px] flex-col overflow-hidden border-0 bg-transparent shadow-none"
      >
        <div className="shrink-0 space-y-2 border-b border-border/50 p-3">
          <div className="flex items-center gap-2">
            <label className="relative flex-1">
              <span className="sr-only">Search swarm board</span>
              <Search
                className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search board messages, @agent, or IOC..."
                data-testid="swarm-board-search"
                className="h-8 pl-8 text-xs"
              />
            </label>
            <Button
              type="button"
              variant={showFilters || kindFilter !== "all" || authorFilter ? "cyan" : "ghost"}
              size="sm"
              onClick={() => setShowFilters((f) => !f)}
              aria-expanded={showFilters}
              aria-label="Toggle board filters"
              className="h-8 px-2.5"
            >
              <Filter className="h-3.5 w-3.5" aria-hidden="true" />
            </Button>
          </div>

          {(showFilters || kindFilter !== "all" || authorFilter) && (
            <div className="flex flex-wrap items-center gap-1.5">
              {(["all", "finding", "verification", "steer"] as const).map((k) => (
                <Button
                  key={k}
                  type="button"
                  size="xs"
                  variant={kindFilter === k ? "default" : "secondary"}
                  onClick={() => setKindFilter(k)}
                >
                  {k === "all" ? "All" : k}
                </Button>
              ))}
              {authorFilter && (
                <Button
                  type="button"
                  size="xs"
                  variant="cyan"
                  onClick={() => setAuthorFilter("")}
                >
                  {authorFilter} ×
                </Button>
              )}
            </div>
          )}
        </div>

        <div className="min-h-0 flex-1 divide-y divide-border/40 overflow-y-auto">
          {filtered.length === 0 && runningWorkers.length === 0 ? (
            <div className="flex h-full min-h-[240px] items-center justify-center p-6 text-center text-xs text-muted-foreground">
              {entries.length === 0
                ? "No board posts yet. Ask @coordinator to draft and launch a Swarm, or select a past Swarm from the sidebar."
                : "No board posts match your current search or filter."}
            </div>
          ) : (
            filtered.map((post) => {
              const avatar = (post.role && ROLE_AVATAR_STYLES[post.role]) || {
                label: post.author.replace(/^@/, "").slice(0, 2).toUpperCase() || "SW",
                cls: "bg-surface text-foreground border-border",
              };
              const isLong = post.content.length > 2400;
              const isExpanded = Boolean(expandedPosts[post.id]);
              const thinkingOpen = Boolean(openThinking[post.id]);
              const assignBisectionTestId = Boolean(post.bisectionWindow && !seenBisectionBadge);
              if (assignBisectionTestId) {
                seenBisectionBadge = true;
              }
              const assignSteerTestId =
                post.role && post.eventKind !== "steer" && !seenSteerRoles.has(post.role);
              if (assignSteerTestId && post.role) {
                seenSteerRoles.add(post.role);
              }

              return (
                <article
                  key={post.id}
                  data-testid={`swarm-board-post-${post.seq}`}
                  className="flex gap-3 px-4 py-3 transition-colors hover:bg-hover/25"
                >
                  <div
                    aria-hidden="true"
                    className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md border font-mono text-[10px] font-bold ${avatar.cls}`}
                  >
                    {avatar.label}
                  </div>

                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() =>
                            setAuthorFilter((cur) => (cur === post.author ? "" : post.author))
                          }
                          className="font-semibold text-bright hover:text-cyan-bright"
                        >
                          {post.author}
                        </button>
                        <ArrowRight className="h-3 w-3 text-muted-foreground" aria-hidden="true" />
                        <span className="text-muted-foreground">{post.recipient}</span>

                        {post.eventKind === "verification" && (
                          <Badge variant="ok" className="text-[9.5px]">
                            verified
                          </Badge>
                        )}
                        {post.eventKind === "steer" && (
                          <Badge variant="cyan" className="text-[9.5px]">
                            steer
                          </Badge>
                        )}
                        {post.eventKind === "brief" && (
                          <Badge variant="secondary" className="text-[9.5px]">
                            brief
                          </Badge>
                        )}
                        {typeof post.latencyMs === "number" && (
                          <span className="font-mono text-[10px] text-muted-foreground">
                            {post.latencyMs}ms
                          </span>
                        )}
                        {post.bisectionWindow && (
                          <Badge
                            variant="purple"
                            data-testid={assignBisectionTestId ? "adaptive-search-bisection-badge" : undefined}
                            className="gap-1 text-[10px]"
                          >
                            <SplitSquareHorizontal className="h-3 w-3" aria-hidden="true" />
                            adaptive_search: {post.bisectionWindow}
                          </Badge>
                        )}
                      </div>

                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[10.5px] text-muted-foreground">
                          #{post.seq} · {formatBoardTime(post.createdAt)}
                        </span>
                        {canOperate && post.role && post.eventKind !== "steer" && (
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            onClick={() => openSteer(post.role as string, post.author)}
                            data-testid={assignSteerTestId ? `steer-worker-${post.role}` : undefined}
                            className="h-6 gap-1 px-1.5 text-[10.5px]"
                          >
                            <Compass className="h-3 w-3" aria-hidden="true" />
                            Steer
                          </Button>
                        )}
                      </div>
                    </div>

                    <div className={isLong && !isExpanded ? "max-h-72 overflow-hidden" : undefined}>
                      <ChatMarkdown content={post.content} />
                    </div>
                    {isLong && (
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedPosts((prev) => ({ ...prev, [post.id]: !prev[post.id] }))
                        }
                        className="text-[11px] font-medium text-cyan-bright hover:underline"
                      >
                        {isExpanded ? "Show less" : "Show full post"}
                      </button>
                    )}

                    {post.entities.length > 0 && (
                      <div className="flex flex-wrap gap-1 pt-0.5">
                        {post.entities.map((ent) => (
                          <button
                            key={ent}
                            type="button"
                            onClick={() => setQuery((cur) => (cur === ent ? "" : ent))}
                            className="rounded border border-border/60 bg-surface px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground hover:border-cyan/60 hover:text-bright"
                          >
                            {ent}
                          </button>
                        ))}
                      </div>
                    )}

                    {post.thinkingText && (
                      <div className="rounded border border-border/50 bg-deep/60">
                        <button
                          type="button"
                          onClick={() =>
                            setOpenThinking((prev) => ({ ...prev, [post.id]: !prev[post.id] }))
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
                            {post.thinkingText}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                </article>
              );
            })
          )}

          {runningWorkers.map((w) => (
            <div
              key={w.id}
              data-testid={`swarm-board-running-${w.role}`}
              className="flex items-center gap-3 px-4 py-2.5 text-xs text-muted-foreground"
            >
              <span
                aria-hidden="true"
                className="h-2 w-2 shrink-0 animate-pulse rounded-full bg-cyan-bright"
              />
              <span className="font-semibold text-bright">{w.name}</span>
              <span className="font-mono text-[10.5px] text-cyan-bright">
                {w.provider ? `${w.provider} / ${w.model_id}` : w.model_id}
              </span>
              <span>Investigating…</span>
            </div>
          ))}

          <div ref={endRef} />
        </div>
      </Card>

      <dialog
        ref={steerDialogRef}
        aria-labelledby="board-steer-dialog-title"
        className="sl-native-dialog w-full max-w-md rounded-lg border border-border-strong bg-card p-5 text-foreground shadow-2xl"
      >
        <form onSubmit={(e) => void submitSteer(e)} className="space-y-3">
          <h3 id="board-steer-dialog-title" className="text-sm font-bold text-bright">
            Steer Worker {steerLabel}
          </h3>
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
