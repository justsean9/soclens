import { Fragment, type KeyboardEvent as ReactKeyboardEvent, useEffect, useMemo, useRef, useState } from "react";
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
import { ForensicInspector } from "./logs/ForensicInspector";
import { LogsFilterBar, type LogStreamKind } from "./logs/LogsFilterBar";
import {
  classifyLog,
  countActiveFilters,
  countLogStreams,
  downloadTextFile,
  filterNormalizedLogs,
  isEditableElement,
  makeDetailRowId,
} from "./logs/logUtils";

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

  const mountedRef = useRef(true);
  const fetchSeqRef = useRef(0);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const rowRefs = useRef<Map<string, HTMLTableRowElement>>(new Map());

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    setLocalRunFilter("");
  }, [runIdFilter]);

  async function refresh() {
    const seq = ++fetchSeqRef.current;
    setLoading(true);
    setLoadError("");
    try {
      const items = await soclensApi.listAuditLogs();
      if (!mountedRef.current || seq !== fetchSeqRef.current) return;
      setLogs(Array.isArray(items) ? items : []);
    } catch (err) {
      if (!mountedRef.current || seq !== fetchSeqRef.current) return;
      setLoadError(String(err));
    } finally {
      if (mountedRef.current && seq === fetchSeqRef.current) {
        setLoading(false);
      }
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  useEffect(() => {
    if (!liveStream) return;
    const id = setInterval(() => {
      const seq = ++fetchSeqRef.current;
      void soclensApi
        .listAuditLogs()
        .then((items) => {
          if (mountedRef.current && seq === fetchSeqRef.current && Array.isArray(items)) {
            setLogs(items);
            setLoadError("");
          }
        })
        .catch(() => {});
    }, 4500);
    return () => clearInterval(id);
  }, [liveStream]);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.defaultPrevented || e.isComposing) return;
      if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) return;
      if (isEditableElement(e.target)) return;
      e.preventDefault();
      searchInputRef.current?.focus();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const effectiveRunFilter = localRunFilter || runIdFilter || "";

  const filterCriteria = useMemo(
    () => ({
      activeStream,
      levelFilter,
      eventFilter,
      moduleFilter,
      searchText,
      blockedOnly,
      runFilter: effectiveRunFilter,
    }),
    [
      activeStream,
      levelFilter,
      eventFilter,
      moduleFilter,
      searchText,
      blockedOnly,
      effectiveRunFilter,
    ],
  );

  const activeFilterCount = countActiveFilters(filterCriteria);

  const normalized = useMemo(
    () => logs.map((entry) => classifyLog(entry, timezone)),
    [logs, timezone],
  );

  const streamCounts = useMemo(() => countLogStreams(normalized), [normalized]);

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

  const filtered = useMemo(
    () => filterNormalizedLogs(normalized, filterCriteria),
    [normalized, filterCriteria],
  );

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

  function focusRowAt(targetIndex: number) {
    const targetEntry = filtered[targetIndex];
    if (!targetEntry) return;
    setSelectedId(targetEntry.id);
    const rowEl = rowRefs.current.get(targetEntry.id);
    if (rowEl) {
      rowEl.focus();
      rowEl.scrollIntoView?.({ block: "nearest" });
    }
  }

  function handleRowKeyDown(
    e: ReactKeyboardEvent<HTMLTableRowElement>,
    rowIndex: number,
    entryId: string,
  ) {
    if (e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return;
    const lowerKey = e.key.toLowerCase();

    if (e.key === "ArrowDown" || lowerKey === "j") {
      e.preventDefault();
      focusRowAt(Math.min(filtered.length - 1, rowIndex + 1));
      return;
    }
    if (e.key === "ArrowUp" || lowerKey === "k") {
      e.preventDefault();
      focusRowAt(Math.max(0, rowIndex - 1));
      return;
    }
    if (e.key === "Home") {
      e.preventDefault();
      focusRowAt(0);
      return;
    }
    if (e.key === "End") {
      e.preventDefault();
      focusRowAt(filtered.length - 1);
      return;
    }
    if (e.key === "Enter" || e.key === " ") {
      if (e.target !== e.currentTarget) return;
      e.preventDefault();
      toggleRowExpand(entryId);
    }
  }

  const countLabel =
    activeFilterCount > 0
      ? `Showing ${filtered.length} of ${normalized.length} events`
      : `${filtered.length} Event${filtered.length === 1 ? "" : "s"}`;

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
        searchInputRef={searchInputRef}
        activeFilterCount={activeFilterCount}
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
        onClearRunFilter={
          localRunFilter || onClearRunFilter
            ? () => {
                setLocalRunFilter("");
                onClearRunFilter?.();
              }
            : undefined
        }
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

      <div className="flex min-h-0 flex-1 flex-col overflow-hidden lg:flex-row">
        <section
          aria-label="Forensic log event stream"
          className="flex min-h-[240px] min-w-0 flex-1 flex-col overflow-hidden border-b border-border lg:border-b-0 lg:border-r"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-header px-3.5 py-2">
            <div className="flex items-center gap-2">
              <strong className="text-xs text-bright">Log &amp; Audit Event Stream</strong>
              <Badge
                variant="default"
                role="status"
                aria-live="polite"
                aria-atomic="true"
                className="font-mono text-[10.5px]"
              >
                {countLabel}
              </Badge>
            </div>
            <span className="text-[11px] text-dim">
              ↑/↓ or j/k navigate • Enter expand • / search
            </span>
          </div>

          <div className="min-h-0 flex-1 overflow-auto bg-deep">
            {loadError && (
              <div
                role="alert"
                className="m-3 flex items-center justify-between gap-2 rounded border border-destructive/60 bg-destructive-bg px-3 py-2 text-xs text-destructive-bright"
              >
                <span>Failed to load audit logs: {loadError}</span>
                <button
                  type="button"
                  onClick={() => void refresh()}
                  className="rounded border border-destructive/50 px-2 py-0.5 text-[11px] font-semibold hover:bg-destructive/20 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                >
                  Retry
                </button>
              </div>
            )}
            <Table role="grid" aria-readonly="true" aria-label="Forensic audit log events">
              <TableHeader>
                <TableRow>
                  <TableHead className="w-8">
                    <span className="sr-only">Expand row</span>
                  </TableHead>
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
                  filtered.map((n, index) => {
                    const isSelected = selectedEntry?.id === n.id;
                    const isExpanded = expandedIds.has(n.id);
                    const detailRowId = makeDetailRowId(n.id);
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
                          ref={(el) => {
                            if (el) rowRefs.current.set(n.id, el);
                            else rowRefs.current.delete(n.id);
                          }}
                          tabIndex={isSelected ? 0 : -1}
                          aria-selected={isSelected}
                          data-state={isSelected ? "selected" : undefined}
                          className={cn(
                            "cursor-pointer focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring",
                            isSelected && "bg-accent-active",
                          )}
                          onClick={() => setSelectedId(n.id)}
                          onKeyDown={(e) => handleRowKeyDown(e, index, n.id)}
                        >
                          <TableCell>
                            <button
                              type="button"
                              tabIndex={isSelected ? 0 : -1}
                              aria-expanded={isExpanded}
                              aria-controls={detailRowId}
                              aria-label={`${isExpanded ? "Collapse" : "Expand"} inline detail for ${n.raw.action || n.id}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                toggleRowExpand(n.id);
                              }}
                              className="rounded px-1.5 py-0.5 font-mono text-xs text-muted-foreground hover:bg-accent hover:text-bright focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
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
                            {n.runId ? n.runId.slice(0, 14) : (n.raw.target || "").slice(0, 14) || "—"}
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
                          <TableRow id={detailRowId} className="bg-bar/60">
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
                              <pre
                                tabIndex={0}
                                className="max-h-40 overflow-auto rounded border border-border bg-deep p-2 font-mono text-[10.5px] text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                              >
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
        </section>

        <aside
          aria-label="Forensic event inspector"
          className="h-[44%] min-h-[220px] shrink-0 overflow-hidden lg:h-auto lg:w-[44%] lg:min-w-[360px] lg:max-w-[600px]"
        >
          <ForensicInspector
            entry={selectedEntry}
            onFilterByRunId={(rid) => setLocalRunFilter(rid)}
          />
        </aside>
      </div>
    </div>
  );
}
