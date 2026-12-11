import { Fragment, useEffect, useMemo, useState } from "react";
import { Badge } from "../components/ui/badge";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../components/ui/table";
import { soclensApi } from "../ipc/client";
import { cn } from "../lib/utils";
import type { ForensicAuditLog, ForensicLogsViewProps } from "../types";
import { ForensicInspector, type NormalizedLogEntry } from "./logs/ForensicInspector";
import { LogsFilterBar, type LogStreamKind } from "./logs/LogsFilterBar";

function formatInTimezone(iso: string, timezone: string): string {
  try {
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return iso;
    return dt.toLocaleString("en-US", {
      timeZone: timezone === "local" ? undefined : timezone,
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
}

function classifyLog(entry: ForensicAuditLog, timezone: string): NormalizedLogEntry {
  const action = (entry.action || "").toLowerCase();
  const status = (entry.status || "").toLowerCase();
  const detail = (entry.detail || "").toLowerCase();
  const target = (entry.target || "").toLowerCase();

  const blocked =
    status.includes("block") ||
    status.includes("denied") ||
    action.includes("block") ||
    detail.includes("blocked");

  let stream: Exclude<LogStreamKind, "ALL"> = "APP_RUNTIME";
  if (
    status.includes("error") ||
    status.includes("fail") ||
    status.includes("denied") ||
    action.includes("error")
  ) {
    stream = "API_ERROR";
  } else if (
    action.includes("http") ||
    action.includes("wire") ||
    action.includes("sync") ||
    action.includes("pam") ||
    action.includes("oauth") ||
    action.includes("probe")
  ) {
    stream = "HTTP_WIRE";
  } else if (
    action.includes("ai") ||
    action.includes("chat") ||
    action.includes("llm") ||
    action.includes("spl") ||
    action.includes("sigma") ||
    action.includes("knowledge") ||
    action.includes("kill_switch") ||
    action.includes("policy") ||
    blocked
  ) {
    stream = "AI_AUDIT";
  } else if (
    action.includes("ui") ||
    action.includes("theme") ||
    action.includes("pref") ||
    action.includes("setting") ||
    action.includes("profile")
  ) {
    stream = "UI_AUDIT";
  }

  let level: NormalizedLogEntry["level"] = "INFO";
  if (blocked) level = "BLOCKED";
  else if (status.includes("error") || status.includes("fail")) level = "ERROR";
  else if (status.includes("warn")) level = "WARN";
  else if (stream === "AI_AUDIT") level = "AUDIT";

  const runMatch =
    entry.target.match(/(run[_-][A-Za-z0-9_-]+)/i) ||
    entry.detail.match(/(run[_-][A-Za-z0-9_-]+)/i);
  const runId = runMatch?.[1] ?? "";

  const service = action.includes("splunk") || target.includes("splunk")
    ? "splunk"
    : action.includes("s1") || action.includes("sentinel")
      ? "sentinelone"
      : action.includes("rf") || action.includes("recorded")
        ? "recorded_future"
        : stream === "AI_AUDIT"
          ? "ai_orchestrator"
          : "soclens_core";

  const moduleName = entry.action.split(".")[0] || entry.action || "runtime";

  const ocsf: Record<string, unknown> = {
    metadata: { version: "1.3.0", product: { name: "SOCLens", vendor_name: "SOCLens" } },
    category_uid: 6,
    category_name: "Application Activity",
    class_uid: 6003,
    class_name: "API Activity",
    activity_name: entry.action,
    time: entry.created_at,
    severity: level,
    status: entry.status,
    actor: { user: { uid: entry.actor } },
    message: entry.detail,
    unmapped: { target: entry.target, stream, run_id: runId || undefined },
  };

  return {
    raw: entry,
    id: entry.id,
    stream,
    level,
    blocked,
    service,
    module: moduleName,
    runId,
    formattedTime: formatInTimezone(entry.created_at, timezone),
    ocsf,
  };
}

function downloadTextFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function ForensicLogsView({
  timezone,
  runIdFilter,
  onClearRunFilter,
}: ForensicLogsViewProps) {
  const [logs, setLogs] = useState<ForensicAuditLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [activeStream, setActiveStream] = useState<LogStreamKind>("ALL");
  const [levelFilter, setLevelFilter] = useState("ALL");
  const [eventFilter, setEventFilter] = useState("ALL");
  const [moduleFilter, setModuleFilter] = useState("ALL");
  const [searchText, setSearchText] = useState("");
  const [blockedOnly, setBlockedOnly] = useState(false);
  const [liveStream, setLiveStream] = useState(true);
  const [localRunFilter, setLocalRunFilter] = useState("");
  const [selectedId, setSelectedId] = useState("");
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());

  async function refresh() {
    setLoading(true);
    setLoadError("");
    try {
      const items = await soclensApi.listAuditLogs();
      setLogs(Array.isArray(items) ? items : []);
    } catch (err) {
      setLoadError(String(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  useEffect(() => {
    if (!liveStream) return;
    const id = setInterval(() => {
      void soclensApi
        .listAuditLogs()
        .then((items) => {
          if (Array.isArray(items)) setLogs(items);
        })
        .catch(() => {});
    }, 4500);
    return () => clearInterval(id);
  }, [liveStream]);

  const effectiveRunFilter = runIdFilter || localRunFilter;

  const normalized = useMemo(
    () => logs.map((entry) => classifyLog(entry, timezone)),
    [logs, timezone],
  );

  const streamCounts = useMemo(() => {
    const counts: Record<LogStreamKind, number> = {
      ALL: normalized.length,
      AI_AUDIT: 0,
      UI_AUDIT: 0,
      APP_RUNTIME: 0,
      API_ERROR: 0,
      HTTP_WIRE: 0,
    };
    for (const n of normalized) {
      counts[n.stream] += 1;
    }
    return counts;
  }, [normalized]);

  const eventTypes = useMemo(
    () => Array.from(new Set(normalized.map((n) => n.raw.action).filter(Boolean))).sort(),
    [normalized],
  );

  const modules = useMemo(
    () =>
      Array.from(
        new Set(normalized.flatMap((n) => [n.service, n.module]).filter(Boolean)),
      ).sort(),
    [normalized],
  );

  const filtered = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    return normalized.filter((n) => {
      if (activeStream !== "ALL" && n.stream !== activeStream) return false;
      if (levelFilter !== "ALL" && n.level !== levelFilter) return false;
      if (eventFilter !== "ALL" && n.raw.action !== eventFilter) return false;
      if (moduleFilter !== "ALL" && n.service !== moduleFilter && n.module !== moduleFilter) {
        return false;
      }
      if (blockedOnly && !n.blocked) return false;
      if (effectiveRunFilter) {
        const rf = effectiveRunFilter.toLowerCase();
        if (
          !n.runId.toLowerCase().includes(rf) &&
          !n.raw.target.toLowerCase().includes(rf) &&
          !n.raw.detail.toLowerCase().includes(rf)
        ) {
          return false;
        }
      }
      if (q) {
        return (
          n.raw.action.toLowerCase().includes(q) ||
          n.raw.actor.toLowerCase().includes(q) ||
          n.raw.target.toLowerCase().includes(q) ||
          n.raw.detail.toLowerCase().includes(q) ||
          n.runId.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [
    normalized,
    activeStream,
    levelFilter,
    eventFilter,
    moduleFilter,
    blockedOnly,
    effectiveRunFilter,
    searchText,
  ]);

  const selectedEntry =
    filtered.find((n) => n.id === selectedId) ?? filtered[0] ?? null;

  const allExpanded =
    filtered.length > 0 && filtered.every((n) => expandedIds.has(n.id));

  function toggleRowExpand(id: string) {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  return (
    <div className="flex h-full min-h-0 flex-col bg-background">
      <LogsFilterBar
        activeStream={activeStream}
        streamCounts={streamCounts}
        allExpanded={allExpanded}
        liveStream={liveStream}
        loading={loading}
        searchText={searchText}
        levelFilter={levelFilter}
        eventFilter={eventFilter}
        moduleFilter={moduleFilter}
        blockedOnly={blockedOnly}
        eventTypes={eventTypes}
        modules={modules}
        runIdFilter={effectiveRunFilter || undefined}
        onStreamChange={setActiveStream}
        onToggleExpandAll={() => {
          if (allExpanded) {
            setExpandedIds(new Set());
          } else {
            setExpandedIds(new Set(filtered.map((n) => n.id)));
          }
        }}
        onToggleLiveStream={() => setLiveStream((v) => !v)}
        onRefresh={() => void refresh()}
        onExportJsonl={() =>
          downloadTextFile(
            "soclens_forensic_logs.jsonl",
            filtered.map((f) => JSON.stringify(f.raw)).join("\n"),
            "application/x-ndjson",
          )
        }
        onExportOcsf={() =>
          downloadTextFile(
            "soclens_forensic_logs_ocsf.json",
            JSON.stringify(filtered.map((f) => f.ocsf), null, 2),
            "application/json",
          )
        }
        onSearchChange={setSearchText}
        onLevelChange={setLevelFilter}
        onEventChange={setEventFilter}
        onModuleChange={setModuleFilter}
        onBlockedOnlyChange={setBlockedOnly}
        onClearRunFilter={() => {
          setLocalRunFilter("");
          onClearRunFilter?.();
        }}
        onReset={() => {
          setActiveStream("ALL");
          setLevelFilter("ALL");
          setEventFilter("ALL");
          setModuleFilter("ALL");
          setSearchText("");
          setBlockedOnly(false);
          setLocalRunFilter("");
          onClearRunFilter?.();
        }}
      />

      <div className="flex min-h-0 flex-1 overflow-hidden">
        <div className="flex min-w-0 flex-1 flex-col overflow-hidden border-r border-border">
          <div className="flex items-center justify-between border-b border-border bg-header px-3.5 py-2">
            <div className="flex items-center gap-2">
              <strong className="text-xs text-bright">Log &amp; Audit Event Stream</strong>
              <Badge variant="default" className="font-mono text-[10.5px]">
                {filtered.length} Event{filtered.length === 1 ? "" : "s"}
              </Badge>
            </div>
            <span className="text-[11px] text-dim">
              Click ▸ for inline expansion • Select row to inspect
            </span>
          </div>

          <div className="sl-scroll-thin min-h-0 flex-1 overflow-auto bg-background p-2.5">
            {loadError && (
              <div
                role="alert"
                className="mb-2.5 flex items-center justify-between gap-2 rounded border border-destructive/60 bg-destructive-bg px-3 py-2 text-xs text-destructive-bright"
              >
                <span>Failed to load audit logs: {loadError}</span>
                <button
                  type="button"
                  onClick={() => void refresh()}
                  className="rounded border border-destructive/50 px-2 py-0.5 text-[11px] font-semibold hover:bg-destructive/20"
                >
                  Retry
                </button>
              </div>
            )}
            <div className="sl-table-surface overflow-hidden rounded-lg border border-border/80 bg-table shadow-sm">
              <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-8" />
                  <TableHead>TIME</TableHead>
                  <TableHead>LEVEL</TableHead>
                  <TableHead>EVENT / MODULE</TableHead>
                  <TableHead>RUN / TRACE</TableHead>
                  <TableHead>SUMMARY, SERVICE &amp; DETAILS</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {loading && filtered.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-8 text-center text-muted-foreground">
                      Loading forensic audit logs...
                    </TableCell>
                  </TableRow>
                ) : filtered.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-8 text-center text-muted-foreground">
                      No forensic log entries match the active stream and filter criteria.
                    </TableCell>
                  </TableRow>
                ) : (
                  filtered.map((n) => {
                    const isSelected = selectedEntry?.id === n.id;
                    const isExpanded = expandedIds.has(n.id);
                    const lvlVariant =
                      n.level === "BLOCKED" || n.level === "ERROR"
                        ? "destructive"
                        : n.level === "WARN"
                          ? "warn"
                          : n.level === "AUDIT"
                            ? "cyan"
                            : "secondary";

                    return (
                      <Fragment key={n.id}>
                        <TableRow
                          data-state={isSelected ? "selected" : undefined}
                          className={cn("cursor-pointer", isSelected && "bg-accent-active hover:bg-accent-active")}
                          onClick={() => setSelectedId(n.id)}
                        >
                          <TableCell
                            onClick={(e) => {
                              e.stopPropagation();
                              toggleRowExpand(n.id);
                            }}
                          >
                            <button
                              type="button"
                              aria-label="Toggle inline detail"
                              className="rounded px-1.5 py-0.5 font-mono text-xs text-muted-foreground hover:bg-accent hover:text-bright"
                            >
                              {isExpanded ? "▾" : "▸"}
                            </button>
                          </TableCell>
                          <TableCell className="whitespace-nowrap font-mono text-[11px] text-dim">
                            {n.formattedTime}
                          </TableCell>
                          <TableCell>
                            <Badge variant={lvlVariant} className="font-mono text-[10px]">
                              {n.level}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <div className="font-mono text-[11px] font-semibold text-accent-soft">
                              {n.raw.action}
                            </div>
                            <div className="text-[10px] text-dim">
                              {n.stream} • {n.module}
                            </div>
                          </TableCell>
                          <TableCell className="font-mono text-[10.5px] text-muted-foreground">
                            {n.runId ? n.runId.slice(0, 14) : n.raw.target.slice(0, 14) || "—"}
                          </TableCell>
                          <TableCell>
                            <div className="text-xs text-bright">
                              {n.raw.detail || n.raw.target || n.raw.action}
                            </div>
                            <div className="mt-0.5 flex items-center gap-1.5">
                              <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[9.5px]">
                                {n.service}
                              </Badge>
                              <span className="text-[10px] text-dim">{n.raw.actor}</span>
                            </div>
                          </TableCell>
                        </TableRow>

                        {isExpanded && (
                          <TableRow className="bg-bar/60">
                            <TableCell colSpan={6} className="p-3">
                              <div className="grid grid-cols-2 gap-2 pb-2 text-[11px] sm:grid-cols-4">
                                <div>
                                  <span className="text-dim">Stream/Level: </span>
                                  <strong className="text-bright">
                                    {n.stream} / {n.level}
                                  </strong>
                                </div>
                                <div>
                                  <span className="text-dim">Actor: </span>
                                  <strong className="text-bright">{n.raw.actor}</strong>
                                </div>
                                <div>
                                  <span className="text-dim">Target: </span>
                                  <strong className="font-mono text-bright">{n.raw.target || "—"}</strong>
                                </div>
                                <div>
                                  <span className="text-dim">Status: </span>
                                  <strong className="text-bright">{n.raw.status}</strong>
                                </div>
                              </div>
                              <pre className="max-h-40 overflow-auto rounded border border-border bg-deep p-2 font-mono text-[10.5px] text-foreground">
                                {JSON.stringify(n.raw, null, 2)}
                              </pre>
                            </TableCell>
                          </TableRow>
                        )}
                      </Fragment>
                    );
                  })
                )}
              </TableBody>
              </Table>
            </div>
          </div>
        </div>

        <div className="w-[44%] min-w-[380px] max-w-[600px] shrink-0">
          <ForensicInspector
            entry={selectedEntry}
            onFilterByRunId={(rid) => setLocalRunFilter(rid)}
          />
        </div>
      </div>
    </div>
  );
}
