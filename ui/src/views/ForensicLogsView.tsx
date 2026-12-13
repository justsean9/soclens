import {
  Fragment,
  type KeyboardEvent as ReactKeyboardEvent,
  useDeferredValue,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { ChevronDown, ChevronRight, ChevronsDownUp, ChevronsUpDown } from "lucide-react";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { JsonCodeBlock } from "../components/ui/JsonCodeBlock";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../components/ui/table";
import { useVirtualList } from "../components/ui/VirtualList";
import { soclensApi } from "../ipc/client";
import { usePersistentScroll } from "../hooks/usePersistentScroll";
import { cn } from "../lib/utils";
import {
  getEphemeralUiState,
  loadWorkspaceUiState,
  saveWorkspaceUiStatePatch,
  updateEphemeralUiState,
} from "../lib/workspaceUiState";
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

type LogRowDensity = "compact" | "detailed";

export function ForensicLogsView({
  timezone,
  runIdFilter,
  onClearRunFilter,
}: ForensicLogsViewProps) {
  const savedLogsRef = useRef(loadWorkspaceUiState().logs);
  const [logs, setLogs] = useState<ForensicAuditLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [activeStream, setActiveStream] = useState<LogStreamKind>(() => savedLogsRef.current.activeStream);
  const [levelFilter, setLevelFilter] = useState(() => savedLogsRef.current.levelFilter);
  const [eventFilter, setEventFilter] = useState(() => savedLogsRef.current.eventFilter);
  const [moduleFilter, setModuleFilter] = useState(() => savedLogsRef.current.moduleFilter);
  const [searchText, setSearchText] = useState(() => getEphemeralUiState().logsSearch);
  const [blockedOnly, setBlockedOnly] = useState(() => savedLogsRef.current.blockedOnly);
  const [liveStream, setLiveStream] = useState(() => savedLogsRef.current.liveStream);
  const [density, setDensity] = useState<LogRowDensity>(() => savedLogsRef.current.density);
  const [localRunFilter, setLocalRunFilter] = useState(() => getEphemeralUiState().logsRunFilter);
  const [selectedId, setSelectedId] = useState(() => savedLogsRef.current.selectedId);
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set(getEphemeralUiState().logsExpandedIds));

  const mountedRef = useRef(true);
  const fetchSeqRef = useRef(0);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const rowRefs = useRef<Map<string, HTMLTableRowElement>>(new Map());
  const scrollBind = usePersistentScroll("logs-table");
  const prevRunIdFilterRef = useRef(runIdFilter);
  const logsStateMountedRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (runIdFilter !== prevRunIdFilterRef.current) {
      prevRunIdFilterRef.current = runIdFilter;
      setLocalRunFilter("");
    }
  }, [runIdFilter]);

  useEffect(() => {
    if (!logsStateMountedRef.current) {
      logsStateMountedRef.current = true;
      return;
    }
    saveWorkspaceUiStatePatch("logs", {
      activeStream,
      levelFilter,
      eventFilter,
      moduleFilter,
      blockedOnly,
      liveStream,
      density,
      selectedId,
    });
  }, [activeStream, levelFilter, eventFilter, moduleFilter, blockedOnly, liveStream, density, selectedId]);

  useEffect(() => {
    updateEphemeralUiState({
      logsSearch: searchText,
      logsRunFilter: localRunFilter,
      logsExpandedIds: Array.from(expandedIds),
    });
  }, [searchText, localRunFilter, expandedIds]);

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
      if (typeof document !== "undefined" && document.hidden) return;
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
    }, 15000);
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

  const deferredSearchText = useDeferredValue(searchText);
  const effectiveRunFilter = localRunFilter || runIdFilter || "";

  const filterCriteria = useMemo(
    () => ({
      activeStream,
      levelFilter,
      eventFilter,
      moduleFilter,
      searchText: deferredSearchText,
      blockedOnly,
      runFilter: effectiveRunFilter,
    }),
    [
      activeStream,
      levelFilter,
      eventFilter,
      moduleFilter,
      deferredSearchText,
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

  const {
    virtualItems: virtualLogItems,
    paddingTop: logsPaddingTop,
    paddingBottom: logsPaddingBottom,
    measureElement: measureLogRow,
    scrollToIndex: scrollToLogIndex,
  } = useVirtualList({
      count: filtered.length,
      estimateSize: (index) => {
        const entry = filtered[index];
        if (entry && expandedIds.has(entry.id)) return 260;
        return density === "compact" ? 36 : 52;
      },
      overscan: 5,
      scrollElementRef: scrollBind.ref,
    });

  const pendingFocusIdRef = useRef<string | null>(null);
  const rowMeasureStateRef = useRef<Map<string, { el: HTMLTableRowElement | null; expanded: boolean }>>(
    new Map(),
  );

  useEffect(() => {
    const pendingId = pendingFocusIdRef.current;
    if (!pendingId) return;
    const rowEl = rowRefs.current.get(pendingId);
    if (rowEl) {
      pendingFocusIdRef.current = null;
      rowEl.focus();
      rowEl.scrollIntoView?.({ block: "nearest" });
    }
  }, [virtualLogItems]);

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
    const align =
      targetIndex === 0 ? "start" : targetIndex === filtered.length - 1 ? "end" : "center";
    scrollToLogIndex(targetIndex, align);
    const rowEl = rowRefs.current.get(targetEntry.id);
    if (rowEl) {
      pendingFocusIdRef.current = null;
      rowEl.focus();
      rowEl.scrollIntoView?.({ block: "nearest" });
    } else {
      pendingFocusIdRef.current = targetEntry.id;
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

  const cellPad = density === "compact" ? "py-1.5" : "py-2";

  return (
    <div data-testid="forensic-logs-view" className="flex h-full min-h-0 flex-col bg-background">
      <LogsFilterBar
        activeStream={activeStream}
        streamCounts={streamCounts}
        liveStream={liveStream}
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
        onToggleLiveStream={() => setLiveStream((v) => !v)}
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
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-header px-3 py-1.5">
            <div className="flex items-center gap-2">
              <h2 className="text-xs font-semibold text-bright">Log &amp; Audit Event Stream</h2>
              <Badge
                variant="meta"
                role="status"
                aria-live="polite"
                aria-atomic="true"
                className="font-mono text-[0.65625rem] tabular-nums"
              >
                {countLabel}
              </Badge>
            </div>
            <div className="flex items-center gap-2">
              <span className="hidden text-[0.6875rem] text-dim xl:inline">
                ↑/↓ or j/k navigate • Enter expand • / search
              </span>
              <div
                role="group"
                aria-label="Row density"
                className="inline-flex rounded-md border border-border bg-deep p-0.5"
              >
                <button
                  type="button"
                  aria-pressed={density === "compact"}
                  onClick={() => setDensity("compact")}
                  className={cn(
                    "rounded px-2 py-0.5 text-[0.65625rem] font-semibold transition-colors",
                    density === "compact"
                      ? "bg-accent-active text-bright"
                      : "text-muted-foreground hover:text-bright",
                  )}
                >
                  Compact
                </button>
                <button
                  type="button"
                  aria-pressed={density === "detailed"}
                  onClick={() => setDensity("detailed")}
                  className={cn(
                    "rounded px-2 py-0.5 text-[0.65625rem] font-semibold transition-colors",
                    density === "detailed"
                      ? "bg-accent-active text-bright"
                      : "text-muted-foreground hover:text-bright",
                  )}
                >
                  Detailed
                </button>
              </div>
              <Button
                type="button"
                size="xs"
                variant={allExpanded ? "default" : "outline"}
                aria-pressed={allExpanded}
                className="sl-win98-btn h-6 px-2 text-[0.65625rem]"
                onClick={() => {
                  if (allExpanded) {
                    setExpandedIds(new Set());
                  } else {
                    setExpandedIds(new Set(filtered.map((n) => n.id)));
                  }
                }}
              >
                {allExpanded ? (
                  <ChevronsDownUp className="h-3 w-3" aria-hidden="true" />
                ) : (
                  <ChevronsUpDown className="h-3 w-3" aria-hidden="true" />
                )}
                {allExpanded ? "Collapse All" : "Expand All"}
              </Button>
            </div>
          </div>

          <div ref={scrollBind.ref} onScroll={scrollBind.onScroll} className="sl-scroll-thin min-h-0 flex-1 overflow-auto bg-background p-2.5">
            {loadError && (
              <div
                role="alert"
                className="mb-2.5 flex items-center justify-between gap-2 rounded border border-destructive/60 bg-destructive-bg px-3 py-2 text-xs text-destructive-bright"
              >
                <span>Failed to load audit logs: {loadError}</span>
                <button
                  type="button"
                  onClick={() => void refresh()}
                  className="rounded border border-destructive/50 px-2 py-0.5 text-[0.6875rem] font-semibold hover:bg-destructive/20 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                >
                  Retry
                </button>
              </div>
            )}
            <div className="sl-table-surface overflow-hidden rounded-lg border border-border/80 bg-table shadow-sm">
              <Table role="grid" aria-readonly="true" aria-label="Forensic audit log events">
                <caption className="sr-only">Forensic audit log events</caption>
                <TableHeader>
                  <TableRow>
                    <TableHead scope="col" className="w-9 px-2">
                      <span className="sr-only">Expand row</span>
                    </TableHead>
                    <TableHead scope="col">TIME</TableHead>
                    <TableHead scope="col">LEVEL</TableHead>
                    <TableHead scope="col">EVENT / MODULE</TableHead>
                    <TableHead scope="col">RUN / TRACE</TableHead>
                    <TableHead scope="col">SUMMARY, SERVICE &amp; DETAILS</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {loading && filtered.length === 0 ? (
                    Array.from({ length: 6 }).map((_, idx) => (
                      <TableRow key={`skeleton-${idx}`} aria-hidden="true">
                        <TableCell className={cn("w-9 px-2", cellPad)}>
                          <div className="sl-skeleton h-5 w-5 rounded" />
                        </TableCell>
                        <TableCell className={cellPad}>
                          <div className="sl-skeleton h-3.5 w-24 rounded" />
                        </TableCell>
                        <TableCell className={cellPad}>
                          <div className="sl-skeleton h-4 w-14 rounded" />
                        </TableCell>
                        <TableCell className={cellPad}>
                          <div className="sl-skeleton h-3.5 w-32 rounded" />
                        </TableCell>
                        <TableCell className={cellPad}>
                          <div className="sl-skeleton h-3.5 w-20 rounded" />
                        </TableCell>
                        <TableCell className={cellPad}>
                          <div className="sl-skeleton h-3.5 w-48 rounded" />
                        </TableCell>
                      </TableRow>
                    ))
                  ) : filtered.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={6} className="py-8 text-center text-muted-foreground">
                        No forensic log entries match the active stream and filter criteria.
                      </TableCell>
                    </TableRow>
                  ) : (
                    <>
                      {logsPaddingTop > 0 && (
                        <tr aria-hidden="true">
                          <td colSpan={6} style={{ height: logsPaddingTop, padding: 0, border: 0 }} />
                        </tr>
                      )}
                      {virtualLogItems.map((vi) => {
                        const index = vi.index;
                        const n = filtered[index];
                        const isSelected = selectedEntry?.id === n.id;
                        const isExpanded = expandedIds.has(n.id);
                        const detailRowId = makeDetailRowId(n.id);
                        const summaryText = n.raw.detail || n.raw.target || n.raw.action;
                        const lvlVariant =
                          n.level === "BLOCKED" || n.level === "ERROR"
                            ? "destructive"
                            : n.level === "WARN"
                              ? "warn"
                              : n.level === "AUDIT"
                                ? "cyan"
                                : "meta";

                        return (
                          <Fragment key={n.id}>
                            <TableRow
                              data-expanded-detail-id={isExpanded ? detailRowId : undefined}
                              ref={(el) => {
                                const prev = rowMeasureStateRef.current.get(n.id);
                                if (el) rowRefs.current.set(n.id, el);
                                else rowRefs.current.delete(n.id);
                                if (!prev || prev.el !== el || prev.expanded !== isExpanded) {
                                  if (el) rowMeasureStateRef.current.set(n.id, { el, expanded: isExpanded });
                                  else rowMeasureStateRef.current.delete(n.id);
                                  measureLogRow(index)(el);
                                }
                              }}
                              tabIndex={isSelected ? 0 : -1}
                              aria-selected={isSelected}
                              data-state={isSelected ? "selected" : undefined}
                              className={cn(
                                "cursor-pointer focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring",
                                isSelected && "bg-accent-active hover:bg-accent-active",
                              )}
                              onClick={() => setSelectedId(n.id)}
                              onKeyDown={(e) => handleRowKeyDown(e, index, n.id)}
                            >
                              <TableCell className={cn("w-9 px-2 align-top", cellPad)}>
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
                                  className="inline-flex h-6 w-6 items-center justify-center rounded border border-border-strong/70 bg-bar/80 text-foreground transition-colors hover:border-accent-brand hover:bg-accent hover:text-bright focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                                >
                                  {isExpanded ? (
                                    <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                                  ) : (
                                    <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                                  )}
                                </button>
                              </TableCell>
                              <TableCell
                                className={cn(
                                  "whitespace-nowrap align-top font-mono text-[11px] tabular-nums text-dim",
                                  cellPad,
                                )}
                              >
                                {n.formattedTime}
                              </TableCell>
                              <TableCell className={cn("align-top", cellPad)}>
                                <Badge variant={lvlVariant} className="font-mono text-[10px]">
                                  {n.level}
                                </Badge>
                              </TableCell>
                              <TableCell className={cn("align-top", cellPad)}>
                                <div className="font-mono text-[11px] font-semibold text-accent-soft">
                                  {n.raw.action}
                                </div>
                                <div className="text-[10px] text-dim">
                                  {n.stream} • {n.module}
                                </div>
                              </TableCell>
                              <TableCell
                                className={cn(
                                  "whitespace-nowrap align-top font-mono text-[10.5px] text-muted-foreground",
                                  cellPad,
                                )}
                              >
                                {n.runId
                                  ? n.runId.slice(0, 14)
                                  : (n.raw.target || "").slice(0, 14) || "—"}
                              </TableCell>
                              <TableCell className={cn("max-w-[360px] align-top", cellPad)}>
                                <div
                                  title={summaryText}
                                  className={cn(
                                    "text-xs text-bright",
                                    density === "compact"
                                      ? "truncate"
                                      : "whitespace-normal break-words",
                                  )}
                                >
                                  {summaryText}
                                </div>
                                <div className="mt-0.5 flex items-center gap-1.5">
                                  <Badge variant="meta" className="px-1.5 py-0 font-mono text-[9.5px]">
                                    {n.service}
                                  </Badge>
                                  <span className="truncate text-[10px] text-dim">{n.raw.actor}</span>
                                </div>
                              </TableCell>
                            </TableRow>

                            {isExpanded && (
                              <TableRow id={detailRowId} className="bg-bar/60">
                                <TableCell colSpan={6} className="align-top p-3">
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
                                      <strong className="font-mono text-bright">
                                        {n.raw.target || "—"}
                                      </strong>
                                    </div>
                                    <div>
                                      <span className="text-dim">Status: </span>
                                      <strong className="text-bright">{n.raw.status}</strong>
                                    </div>
                                  </div>
                                  <JsonCodeBlock
                                    data={n.raw}
                                    maxHeightClassName="max-h-48"
                                    ariaLabel={`Inline forensic JSON for ${n.id}`}
                                  />
                                </TableCell>
                              </TableRow>
                            )}
                          </Fragment>
                        );
                      })}
                      {logsPaddingBottom > 0 && (
                        <tr aria-hidden="true">
                          <td colSpan={6} style={{ height: logsPaddingBottom, padding: 0, border: 0 }} />
                        </tr>
                      )}
                    </>
                  )}
                </TableBody>
              </Table>
            </div>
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
