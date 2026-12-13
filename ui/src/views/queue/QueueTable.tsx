import { useMemo, useState, type ReactNode } from "react";
import { usePersistentScroll } from "../../hooks/usePersistentScroll";
import { GitMerge, GripVertical, Loader2, Sparkles, UserCheck, X } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../../components/ui/table";
import { useVirtualList } from "../../components/ui/VirtualList";
import {
  DEFAULT_QUEUE_COLUMN_ORDER,
  normalizeQueueColumnOrder,
  resolveDispositionDisplayLabel,
  resolveProviderDescriptor,
  resolveStatusDisplayLabel,
} from "../../lib/alertProviders";
import { cn } from "../../lib/utils";
import { computeAlertSla, DEFAULT_QUEUE_SLA_CONFIG, type QueueSlaConfig } from "../../lib/queueSla";
import type { AlertQueueItem, ProviderDescriptor, QueueColKey, QueueDensity, ViewId } from "../../types";

export type QueueSortKey = "time" | "source" | "severity" | "tenant" | "rule";

export interface QueueTableProps {
  items: AlertQueueItem[];
  totalItemCount: number;
  selectedAlert: AlertQueueItem | null;
  checkedIds: Set<string>;
  checkedAlerts: AlertQueueItem[];
  providers: ProviderDescriptor[];
  visibleCols: Record<QueueColKey, boolean>;
  columnOrder?: QueueColKey[];
  density: QueueDensity;
  sortKey: QueueSortKey;
  sortDir: "asc" | "desc";
  syncing: boolean;
  triagingAlertIds?: ReadonlySet<string>;
  paneWidth?: number;
  onSelectAlert: (alert: AlertQueueItem) => void;
  onToggleChecked: (alertId: string) => void;
  onToggleAllVisible: () => void;
  onClearChecked: () => void;
  onSort: (key: QueueSortKey) => void;
  onReorderColumn?: (fromKey: QueueColKey, toKey: QueueColKey) => void;
  onCorrelateSelected: () => void;
  onOpenBulkCloseout: () => void;
  onBulkAssignToSelf: () => Promise<void>;
  onRefreshQueue: () => void;
  onResetFilters?: () => void;
  onOpenView: (v: ViewId) => void;
  slaConfig?: QueueSlaConfig;
}

function severityVariant(sev: string): "destructive" | "sevHigh" | "default" | "meta" {
  const s = sev.toLowerCase();
  if (s === "critical") return "destructive";
  if (s === "high") return "sevHigh";
  if (s === "medium") return "default";
  return "meta";
}

function verdictPillInfo(item: AlertQueueItem): {
  label: string;
  variant: "destructive" | "ok" | "warn" | "benign" | "meta";
} {
  const ai = item.ai_triage;
  if (ai?.status === "ready") {
    const v = ai.verdict.toLowerCase();
    const pct = `${Math.round(ai.confidence)}%`;
    if (v === "true_positive" || v === "threat") return { label: `TP ${pct}`, variant: "destructive" };
    if (v === "false_positive" || v === "clean") return { label: `FP ${pct}`, variant: "ok" };
    if (v === "benign_positive" || v === "spam" || v === "benign") {
      return { label: v === "spam" ? `SPAM ${pct}` : `BENIGN ${pct}`, variant: "benign" };
    }
    if (v === "suspicious") return { label: `SUSP ${pct}`, variant: "warn" };
  }
  const disp = (item.disposition || "").toLowerCase();
  if (disp === "true_positive" || disp === "threat" || disp === "disposition:1" || disp === "disposition:7") {
    return { label: "TP", variant: "destructive" };
  }
  if (disp === "false_positive" || disp === "clean" || disp === "disposition:3" || disp === "disposition:4") {
    return { label: "FP", variant: "ok" };
  }
  if (disp === "benign_positive" || disp === "spam" || disp === "benign" || disp === "disposition:2") {
    return { label: disp === "spam" ? "SPAM" : "BENIGN", variant: "benign" };
  }
  return { label: "Untriaged", variant: "meta" };
}

function formatAgeCompact(iso: string): string {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return iso;
  const mins = Math.max(0, Math.round((Date.now() - ts) / 60000));
  if (mins < 1) return "now";
  if (mins < 60) return `${mins}m`;
  const hrs = Math.round(mins / 60);
  return hrs < 24 ? `${hrs}h` : `${Math.round(hrs / 24)}d`;
}

const SORTABLE_COL: Partial<Record<QueueColKey, QueueSortKey>> = {
  source: "source",
  severity: "severity",
  tenant: "tenant",
  rule: "rule",
  time: "time",
};

export function QueueTable({
  items,
  totalItemCount,
  selectedAlert,
  checkedIds,
  checkedAlerts,
  providers,
  visibleCols,
  columnOrder,
  density,
  sortKey,
  sortDir,
  syncing,
  triagingAlertIds,
  paneWidth = 0,
  slaConfig = DEFAULT_QUEUE_SLA_CONFIG,
  onSelectAlert,
  onToggleChecked,
  onToggleAllVisible,
  onClearChecked,
  onSort,
  onReorderColumn,
  onCorrelateSelected,
  onOpenBulkCloseout,
  onBulkAssignToSelf,
  onRefreshQueue,
  onResetFilters,
  onOpenView,
}: QueueTableProps) {
  const [dragCol, setDragCol] = useState<QueueColKey | null>(null);
  const scrollBind = usePersistentScroll("queue-table");
  const estimatedRowHeight = density === "compact" ? 36 : density === "spacious" ? 64 : 46;
  const { virtualItems, paddingTop, paddingBottom, measureElement } = useVirtualList({
    count: items.length,
    estimateSize: estimatedRowHeight,
    overscan: 6,
    scrollElementRef: scrollBind.ref,
  });
  const [dragOverCol, setDragOverCol] = useState<QueueColKey | null>(null);
  const [assigningBulk, setAssigningBulk] = useState(false);
  const [bulkAssignError, setBulkAssignError] = useState<string | null>(null);

  const allVisibleChecked = items.length > 0 && items.every((item) => checkedIds.has(item.id));
  const compactSplit = paneWidth > 0 && paneWidth < 1080;
  const ultraTight = paneWidth > 0 && paneWidth < 680;
  const showOwner = Boolean(visibleCols.assignee) && !compactSplit;
  const showAge = Boolean(visibleCols.time) && (paneWidth === 0 || paneWidth >= 920);
  const showTenant = Boolean(visibleCols.tenant) && (paneWidth === 0 || paneWidth >= 760);
  const rowPadding = density === "compact" ? "py-1" : density === "spacious" ? "py-2.5" : "py-1.5";
  const cellPad = compactSplit ? cn(rowPadding, "px-1.5") : cn(rowPadding, "px-2");
  const allowTwoLineWrap = density !== "compact";
  const sortArrow = (k: QueueSortKey) => (sortKey === k ? (sortDir === "asc" ? "▴" : "▾") : "⇅");

  const effectiveOrderedCols = useMemo<QueueColKey[]>(() => {
    const normalized = normalizeQueueColumnOrder(columnOrder ?? DEFAULT_QUEUE_COLUMN_ORDER);
    return normalized.filter((k) => {
      if (k === "assignee") return showOwner;
      if (k === "time") return showAge;
      if (k === "tenant") return showTenant;
      return Boolean(visibleCols[k]);
    });
  }, [columnOrder, visibleCols, showOwner, showAge, showTenant]);

  function headerMeta(colKey: QueueColKey): { label: string; className: string } {
    switch (colKey) {
      case "source":
        return { label: `SOURCE ${sortArrow("source")}`, className: cn("cursor-pointer whitespace-nowrap", compactSplit ? "w-[74px] px-1.5" : "w-[84px] px-2") };
      case "severity":
        return { label: `SEV ${sortArrow("severity")}`, className: cn("cursor-pointer whitespace-nowrap", compactSplit ? "w-[96px] px-1.5" : "w-[112px] px-2") };
      case "tenant":
        return { label: `TENANT ${sortArrow("tenant")}`, className: cn("cursor-pointer whitespace-nowrap", compactSplit ? "w-[116px] px-1.5" : "w-32 px-2") };
      case "rule":
        return { label: `FINDING / RULE ${sortArrow("rule")}`, className: cn("cursor-pointer", compactSplit ? "px-1.5" : "min-w-[220px] px-2") };
      case "notes":
        return {
          label: ultraTight ? "AI" : "AI VERDICT & DRAFT",
          className: cn(ultraTight ? "w-[82px] px-1.5 whitespace-nowrap" : compactSplit ? "w-[32%] px-1.5" : "min-w-[250px] px-2"),
        };
      case "assignee":
        return { label: "OWNER", className: "w-24 whitespace-nowrap px-2" };
      case "time":
        return { label: `AGE ${sortArrow("time")}`, className: cn("cursor-pointer whitespace-nowrap", compactSplit ? "w-12 px-1.5" : "w-14 px-2") };
      case "id":
        return { label: "EVENT ID", className: "w-32 whitespace-nowrap px-2" };
      case "status":
        return { label: "STATUS", className: "w-32 whitespace-nowrap px-2" };
      case "entities":
        return { label: "ENTITIES", className: "min-w-[160px] px-2" };
      case "verdict":
        return { label: "DISPOSITION", className: "w-36 whitespace-nowrap px-2" };
    }
  }

  function renderCell(
    colKey: QueueColKey,
    item: AlertQueueItem,
    prov: ProviderDescriptor,
    vp: { label: string; variant: "destructive" | "ok" | "warn" | "benign" | "meta" },
    draftPreview: string,
  ): ReactNode {
    switch (colKey) {
      case "source":
        return (
          <TableCell key="source" className={cellPad}>
            <Badge variant="meta" className="shrink-0 whitespace-nowrap font-mono text-[0.625rem]" title={prov.display_name}>
              {prov.short_badge}
            </Badge>
          </TableCell>
        );
      case "severity": {
        const sla = slaConfig.enabled ? computeAlertSla(item, slaConfig) : null;
        return (
          <TableCell key="severity" className={cellPad}>
            <div className="flex flex-col items-start gap-0.5">
              <Badge variant={severityVariant(item.severity)} className="shrink-0 whitespace-nowrap capitalize">
                {item.severity}
              </Badge>
              {sla && sla.status !== "closed" && (
                <span
                  className={cn(
                    "inline-flex items-center gap-1 whitespace-nowrap font-mono text-[0.625rem] tabular-nums leading-tight",
                    sla.status === "breached"
                      ? "font-semibold text-destructive-bright"
                      : sla.status === "at_risk"
                        ? "text-warn-bright"
                        : "text-dim",
                  )}
                  title={`SLA ${sla.status.replace("_", " ")} (target ${sla.targetMins}m)`}
                >
                  {sla.status === "breached" && (
                    <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-destructive-bright" aria-hidden="true" />
                  )}
                  {sla.status === "at_risk" && (
                    <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-warn-bright" aria-hidden="true" />
                  )}
                  <span>{sla.label}</span>
                </span>
              )}
            </div>
          </TableCell>
        );
      }
      case "tenant":
        return (
          <TableCell key="tenant" className={cellPad}>
            <div className="truncate font-semibold text-bright">{item.tenant_id || "—"}</div>

          </TableCell>
        );
      case "rule":
        return (
          <TableCell key="rule" className={cellPad}>
            <div
              className={cn(
                "font-semibold leading-snug text-bright",
                allowTwoLineWrap ? "line-clamp-2 break-words" : "truncate",
              )}
              title={item.title}
            >
              {item.title}
            </div>
            {item.external_id && (
              <div className="mt-0.5 truncate font-mono text-[10px] text-dim">{item.external_id}</div>
            )}
            {density === "spacious" && draftPreview && (
              <div className="mt-0.5 line-clamp-2 text-[0.6875rem] text-muted-foreground">{draftPreview}</div>
            )}
          </TableCell>
        );
      case "notes": {
        const isRowTriaging = Boolean(triagingAlertIds?.has(item.id));
        return (
          <TableCell key="notes" className={cellPad}>
            <div className={cn("flex min-w-0 gap-1.5", allowTwoLineWrap ? "items-start" : "items-center")}>
              {isRowTriaging ? (
                <Badge
                  variant="cyan"
                  data-testid={`row-triaging-${item.id}`}
                  className="mt-0.5 shrink-0 animate-pulse whitespace-nowrap font-mono text-[0.59375rem]"
                >
                  <Loader2 className="mr-1 h-2.5 w-2.5 animate-spin" />
                  Triaging...
                </Badge>
              ) : (
                <Badge variant={vp.variant} className="mt-0.5 shrink-0 whitespace-nowrap font-mono text-[0.59375rem]">{vp.label}</Badge>
              )}
              {!ultraTight && draftPreview && (
                <span
                  title={draftPreview}
                  className={cn(
                    "min-w-0 text-[0.6875rem] leading-snug text-muted-foreground",
                    allowTwoLineWrap ? "line-clamp-2 break-words" : "truncate",
                  )}
                >
                  {draftPreview}
                </span>
              )}
            </div>
          </TableCell>
        );
      }
      case "assignee":
        return (
          <TableCell key="assignee" className={cn(cellPad, "whitespace-nowrap text-[0.6875rem]")}>
            {item.assignee ? (
              <span className="truncate font-medium text-foreground">{item.assignee}</span>
            ) : (
              <span
                data-testid="unassigned-pill"
                className="text-[0.6875rem] italic text-dim"
              >
                unassigned
              </span>
            )}
          </TableCell>
        );
      case "time":
        return (
          <TableCell key="time" className={cn(cellPad, "whitespace-nowrap font-mono text-[0.6875rem] text-dim")} title={item.occurred_at}>
            {formatAgeCompact(item.occurred_at)}
          </TableCell>
        );
      case "id":
        return <TableCell key="id" className={cn(rowPadding, "font-mono text-[0.6875rem]")}>{item.external_id}</TableCell>;
      case "status":
        return (
          <TableCell key="status" className={cn(rowPadding, "max-w-[180px] truncate text-[0.6875rem]")} title={resolveStatusDisplayLabel(item, prov)}>
            {resolveStatusDisplayLabel(item, prov)}
          </TableCell>
        );
      case "entities":
        return (
          <TableCell key="entities" className={rowPadding}>
            <div className="flex flex-wrap gap-1">
              {item.entities.slice(0, 2).map((e) => (
                <Badge key={e} variant="meta" className="font-mono text-[0.59375rem]">{e}</Badge>
              ))}
            </div>
          </TableCell>
        );
      case "verdict":
        return (
          <TableCell key="verdict" className={cn(rowPadding, "max-w-[200px] truncate text-[0.6875rem]")} title={resolveDispositionDisplayLabel(item, prov)}>
            {resolveDispositionDisplayLabel(item, prov)}
          </TableCell>
        );
    }
  }

  return (
    <div
      ref={scrollBind.ref}
      onScroll={scrollBind.onScroll}
      data-testid="queue-table"
      tabIndex={0}
      aria-label="Alert queue table"
      className="sl-scroll-thin relative min-h-0 min-w-[320px] flex-1 overflow-auto bg-background p-2.5 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
    >
      <div className="sl-table-surface overflow-hidden rounded-lg border border-border/80 bg-table shadow-sm">
        <Table className={cn("w-full", compactSplit ? "table-fixed" : "table-auto")}>
        <caption className="sr-only">
          Security Alert Queue ({items.length} of {totalItemCount} alerts)
        </caption>
        <TableHeader className="sticky top-0 z-10 bg-table-head">
          <TableRow>
            <TableHead scope="col" className="w-8 px-2">
              <Checkbox
                aria-label="Select all visible alerts"
                checked={allVisibleChecked}
                indeterminate={checkedAlerts.length > 0 && !allVisibleChecked}
                onChange={onToggleAllVisible}
              />
            </TableHead>
            {effectiveOrderedCols.map((colKey) => {
              const meta = headerMeta(colKey);
              const sortTarget = SORTABLE_COL[colKey];
              const isDropTarget = dragOverCol === colKey && dragCol !== colKey;
              const ariaSort = sortTarget
                ? sortKey === sortTarget
                  ? sortDir === "asc"
                    ? "ascending"
                    : "descending"
                  : "none"
                : undefined;
              return (
                <TableHead
                  key={colKey}
                  scope="col"
                  aria-sort={ariaSort}
                  data-col-key={colKey}
                  draggable={Boolean(onReorderColumn)}
                  title={onReorderColumn ? "Drag to reorder column" : undefined}
                  onDragStart={(e) => {
                    if (!onReorderColumn) return;
                    setDragCol(colKey);
                    e.dataTransfer?.setData("text/plain", colKey);
                    if (e.dataTransfer) e.dataTransfer.effectAllowed = "move";
                  }}
                  onDragOver={(e) => {
                    if (!onReorderColumn) return;
                    e.preventDefault();
                    if (dragOverCol !== colKey) setDragOverCol(colKey);
                  }}
                  onDragLeave={() => {
                    if (dragOverCol === colKey) setDragOverCol(null);
                  }}
                  onDrop={(e) => {
                    if (!onReorderColumn) return;
                    e.preventDefault();
                    const from = (dragCol || e.dataTransfer?.getData("text/plain")) as QueueColKey;
                    setDragCol(null);
                    setDragOverCol(null);
                    if (from && from !== colKey) onReorderColumn(from, colKey);
                  }}
                  onDragEnd={() => {
                    setDragCol(null);
                    setDragOverCol(null);
                  }}
                  className={cn(
                    "group",
                    meta.className,
                    onReorderColumn && "select-none",
                    dragCol === colKey && "opacity-60",
                    isDropTarget && "border-l-2 border-l-cyan-bright bg-accent-active/40",
                  )}
                >
                  {sortTarget ? (
                    <button
                      type="button"
                      onClick={() => onSort(sortTarget)}
                      className="inline-flex w-full items-center gap-1 rounded text-left hover:text-bright focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                    >
                      {onReorderColumn && (
                        <GripVertical
                          className="h-3 w-3 shrink-0 opacity-0 transition-opacity group-hover:opacity-60 group-focus-visible:opacity-60"
                          aria-hidden="true"
                        />
                      )}
                      <span>{meta.label}</span>
                    </button>
                  ) : (
                    <span className="inline-flex items-center gap-1">
                      {onReorderColumn && (
                        <GripVertical
                          className="h-3 w-3 shrink-0 opacity-0 transition-opacity group-hover:opacity-60 group-focus-visible:opacity-60"
                          aria-hidden="true"
                        />
                      )}
                      <span>{meta.label}</span>
                    </span>
                  )}
                </TableHead>
              );
            })}
          </TableRow>
        </TableHeader>
        <TableBody>
          {items.length === 0 ? (
            <TableRow>
              <TableCell colSpan={effectiveOrderedCols.length + 1} className="p-0 text-center text-muted-foreground">
                <div className="flex min-h-[260px] flex-col items-center justify-center gap-3 px-4 py-10">
                  <div className="max-w-md text-xs text-muted-foreground">
                    {totalItemCount === 0
                      ? "No alerts in queue yet. Sync live connectors or configure sources in Settings."
                      : "No queue findings match the active source and filter criteria."}
                  </div>
                  <div className="flex items-center justify-center gap-2">
                    {totalItemCount > 0 && onResetFilters ? (
                      <Button type="button" size="xs" variant="default" onClick={onResetFilters}>
                        Reset Filters
                      </Button>
                    ) : (
                      <>
                        <Button type="button" size="xs" variant="cyan" disabled={syncing} onClick={onRefreshQueue}>
                          {syncing ? "Syncing..." : "Sync Live Connectors"}
                        </Button>
                        <Button type="button" size="xs" variant="ghost" onClick={() => onOpenView("settings")}>
                          Settings
                        </Button>
                      </>
                    )}
                  </div>
                </div>
              </TableCell>
            </TableRow>
          ) : (
            <>
              {paddingTop > 0 && (
                <tr aria-hidden="true">
                  <td
                    colSpan={effectiveOrderedCols.length + 1}
                    style={{ height: paddingTop, padding: 0, border: 0 }}
                  />
                </tr>
              )}
              {virtualItems.map((vi) => {
                const item = items[vi.index];
                const active = selectedAlert?.id === item.id;
                const checked = checkedIds.has(item.id);
                const prov = resolveProviderDescriptor(item.source, providers);
                const vp = verdictPillInfo(item);
                const draftPreview = (item.closeout_note || item.ai_triage?.executive_summary || item.summary || "").replace(/\*\*/g, "");
                return (
                  <TableRow
                    key={item.id}
                    ref={measureElement(vi.index)}
                    tabIndex={0}
                    data-testid={`queue-row-${item.id}`}
                    data-state={active ? "selected" : undefined}
                    className={cn(
                      "cursor-pointer focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring",
                      active && "bg-accent-active hover:bg-accent-active",
                    )}
                    onClick={() => onSelectAlert(item)}
                    onKeyDown={(e) => {
                      if (e.target !== e.currentTarget) return;
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        onSelectAlert(item);
                      }
                    }}
                  >
                    <TableCell className={cn(rowPadding, "px-2")} onClick={(e) => e.stopPropagation()}>
                      <Checkbox
                        aria-label={`Select ${item.external_id}`}
                        checked={checked}
                        onChange={() => onToggleChecked(item.id)}
                      />
                    </TableCell>
                    {effectiveOrderedCols.map((colKey) => renderCell(colKey, item, prov, vp, draftPreview))}
                  </TableRow>
                );
              })}
              {paddingBottom > 0 && (
                <tr aria-hidden="true">
                  <td
                    colSpan={effectiveOrderedCols.length + 1}
                    style={{ height: paddingBottom, padding: 0, border: 0 }}
                  />
                </tr>
              )}
            </>
          )}
        </TableBody>
        </Table>
      </div>

      {checkedAlerts.length >= 2 && (
        <div className="sticky bottom-3 left-1/2 z-30 mx-auto flex w-fit flex-wrap items-center gap-2 rounded-full border border-border-strong bg-popover/95 px-3.5 py-1.5 shadow-2xl backdrop-blur">
          <Badge variant="default" className="font-mono text-[0.65625rem]">{checkedAlerts.length} selected</Badge>
          <Button type="button" size="xs" variant="cyan" onClick={onCorrelateSelected}>
            <GitMerge className="h-3 w-3" />AI Correlate in Copilot
          </Button>
          <Button type="button" size="xs" variant="ok" onClick={onOpenBulkCloseout}>
            <Sparkles className="h-3 w-3" />Bulk Approve AI Closeouts
          </Button>
          <Button
            type="button"
            size="xs"
            variant="secondary"
            disabled={assigningBulk}
            onClick={() => {
              setAssigningBulk(true);
              setBulkAssignError(null);
              void onBulkAssignToSelf()
                .catch((err) => setBulkAssignError(err instanceof Error ? err.message : String(err)))
                .finally(() => setAssigningBulk(false));
            }}
          >
            {assigningBulk ? <Loader2 className="h-3 w-3 animate-spin" /> : <UserCheck className="h-3 w-3" />}
            {assigningBulk ? "Assigning..." : "Assign to Me"}
          </Button>
          <Button type="button" size="xs" variant="ghost" onClick={onClearChecked}>
            <X className="h-3 w-3" />Clear
          </Button>
          {bulkAssignError && (
            <span role="alert" className="text-[0.65625rem] text-destructive-bright">
              {bulkAssignError}
            </span>
          )}
        </div>
      )}
    </div>
  );
}
