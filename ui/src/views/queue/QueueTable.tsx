import { useEffect, useId, useMemo, useRef, useState } from "react";
import { AlertTriangle, GitMerge, GripVertical, Loader2, Play, Sparkles, UserCheck, X } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "../../components/ui/table";
import { useVirtualList } from "../../components/ui/VirtualList";
import { usePersistentScroll } from "../../hooks/usePersistentScroll";
import { DEFAULT_QUEUE_COLUMN_ORDER, normalizeQueueColumnOrder, resolveProviderDescriptor } from "../../lib/alertProviders";
import { canQuickStartInProgress } from "../../lib/esWorkflow/workflow";
import { isSingleTenantSelection, type AlertCluster, type QueueAlertGroup } from "../../lib/queueGrouping";
import { cn } from "../../lib/utils";
import type { AlertQueueItem, ProviderDescriptor, QueueColKey, QueueDensity, QueueSortBy, ViewId } from "../../types";
import { QueueTableGroupRow, renderQueueTableCell } from "./QueueTableCells";

export type QueueSortKey = QueueSortBy;

export interface QueueTableProps {
  items: AlertQueueItem[];
  groups?: QueueAlertGroup[];
  collapsedGroups?: ReadonlySet<string>;
  onToggleGroupCollapsed?: (key: string) => void;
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
  timezone?: string | null;
  triagingAlertIds?: ReadonlySet<string>;
  paneWidth?: number;
  siteByAlertId?: ReadonlyMap<string, string>;
  clusterByAlertId?: ReadonlyMap<string, AlertCluster>;
  currentAnalystId?: string;
  /** @deprecated Ignored; SLA tracking has been removed. */
  slaHighlightMode?: boolean;
  onSelectAlert: (alert: AlertQueueItem) => void;
  onToggleChecked: (alertId: string) => void;
  onToggleAllVisible: () => void;
  onClearChecked: () => void;
  onSort: (key: QueueSortKey) => void;
  onReorderColumn?: (fromKey: QueueColKey, toKey: QueueColKey) => void;
  onCorrelateSelected: () => void;
  onOpenBulkCloseout: () => void;
  onBulkAssignToSelf: () => Promise<void>;
  onBulkMarkInProgress?: (alerts: AlertQueueItem[]) => Promise<void>;
  onAssignToSelf?: (alert: AlertQueueItem) => void | Promise<void>;
  onOpenCloseoutDialog?: (alert: AlertQueueItem) => void;
  onQuickStartInProgress?: (alert: AlertQueueItem) => void | Promise<unknown>;
  onQuickReopen?: (alert: AlertQueueItem) => void | Promise<unknown>;
  onSelectGroupAlerts?: (alertIds: string[]) => void;
  onStartGroupAlerts?: (alertIds: string[]) => void | Promise<void>;
  onCloseGroupAlerts?: (alertIds: string[]) => void;
  onReviewGroupFps?: (alertIds: string[]) => void;
  onCorrelateGroup?: (alertIds: string[]) => void;
  onRefreshQueue: () => void;
  onResetFilters?: () => void;
  onOpenView: (v: ViewId) => void;
  onRowContextMenu?: (alert: AlertQueueItem, x: number, y: number) => void;
  /** @deprecated Ignored; SLA tracking has been removed. */
  slaConfig?: unknown;
}

type VirtualRow =
  | { kind: "group"; group: QueueAlertGroup; collapsed: boolean; depth: 0 | 1 }
  | { kind: "alert"; alert: AlertQueueItem; depth: 0 | 1 | 2 };

const SORTABLE_COL: Partial<Record<QueueColKey, QueueSortKey>> = {
  source: "source",
  severity: "severity",
  tenant: "tenant",
  rule: "rule",
  time: "time",
  status: "status",
  assignee: "assignee",
  verdict: "verdict",
};

const SORT_LABEL: Record<QueueSortKey, string> = {
  source: "source",
  severity: "severity",
  tenant: "tenant and site",
  rule: "finding",
  time: "age",
  status: "status",
  assignee: "owner",
  verdict: "disposition",
};

export function QueueTable({
  items, groups, collapsedGroups: controlledCollapsed, onToggleGroupCollapsed,
  totalItemCount, selectedAlert, checkedIds, checkedAlerts,
  providers, visibleCols, columnOrder, density, sortKey, sortDir, syncing, timezone,
  triagingAlertIds, paneWidth = 0, siteByAlertId, clusterByAlertId,
  currentAnalystId = "",
  onSelectAlert, onToggleChecked, onToggleAllVisible, onClearChecked, onSort,
  onReorderColumn, onCorrelateSelected, onOpenBulkCloseout, onBulkAssignToSelf, onBulkMarkInProgress,
  onAssignToSelf, onOpenCloseoutDialog, onQuickStartInProgress, onQuickReopen,
  onSelectGroupAlerts, onStartGroupAlerts, onCloseGroupAlerts, onReviewGroupFps,
  onCorrelateGroup, onRefreshQueue, onResetFilters, onOpenView, onRowContextMenu,
}: QueueTableProps) {
  const captionId = useId();
  const [dragCol, setDragCol] = useState<QueueColKey | null>(null);
  const [dragOverCol, setDragOverCol] = useState<QueueColKey | null>(null);
  const [localCollapsed, setLocalCollapsed] = useState<Set<string>>(() => new Set());
  const [openClusterId, setOpenClusterId] = useState<string | null>(null);
  const [assigningBulk, setAssigningBulk] = useState(false);
  const [startingBulk, setStartingBulk] = useState(false);
  const [bulkAssignError, setBulkAssignError] = useState<string | null>(null);
  const [sortAnnouncement, setSortAnnouncement] = useState("");
  const mountedSortRef = useRef(false);

  const collapsedGroups = controlledCollapsed ?? localCollapsed;
  const toggleGroup = (key: string) => {
    if (onToggleGroupCollapsed) onToggleGroupCollapsed(key);
    else setLocalCollapsed((prev) => { const n = new Set(prev); if (n.has(key)) n.delete(key); else n.add(key); return n; });
  };

  useEffect(() => {
    if (!mountedSortRef.current) { mountedSortRef.current = true; return; }
    setSortAnnouncement(`Sorted by ${SORT_LABEL[sortKey]} ${sortDir === "asc" ? "ascending" : "descending"}`);
  }, [sortKey, sortDir]);

  const hasGroups = Boolean(groups && groups.length > 0);
  const hasSubgroups = useMemo(
    () => Boolean(groups?.some((g) => (g.subgroups?.length ?? 0) > 0)),
    [groups],
  );
  const collapseResetKey = useMemo(
    () =>
      JSON.stringify([
        groups?.map((g) => [g.key, g.subgroups?.length ?? 0]) ?? [],
        Array.from(collapsedGroups).sort(),
      ]),
    [groups, collapsedGroups],
  );

  const rows = useMemo<VirtualRow[]>(() => {
    if (groups && groups.length > 0) {
      const out: VirtualRow[] = [];
      for (const group of groups) {
        const collapsed = collapsedGroups.has(group.key);
        out.push({ kind: "group", group, collapsed, depth: 0 });
        if (collapsed) continue;
        if (group.subgroups && group.subgroups.length > 0) {
          for (const sub of group.subgroups) {
            const subCollapsed = collapsedGroups.has(sub.key);
            out.push({ kind: "group", group: sub, collapsed: subCollapsed, depth: 1 });
            if (!subCollapsed) {
              for (const alert of sub.alerts) out.push({ kind: "alert", alert, depth: 2 });
            }
          }
        } else {
          for (const alert of group.alerts) out.push({ kind: "alert", alert, depth: 1 });
        }
      }
      return out;
    }
    return items.map((alert) => ({ kind: "alert", alert, depth: 0 }));
  }, [groups, items, collapsedGroups]);

  const scrollBind = usePersistentScroll("queue-table");
  const estimatedRowHeight = density === "compact" ? 36 : density === "spacious" ? 64 : 46;
  const { virtualItems, paddingTop, paddingBottom, measureElement } = useVirtualList({
    count: rows.length,
    estimateSize: (idx) => (rows[idx]?.kind === "group" ? 40 : estimatedRowHeight),
    overscan: 6,
    scrollElementRef: scrollBind.ref,
    resetKey: collapseResetKey,
  });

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
  const tenantCheck = useMemo(() => isSingleTenantSelection(checkedAlerts), [checkedAlerts]);
  const startableChecked = useMemo(
    () => checkedAlerts.filter((a) => canQuickStartInProgress(a, resolveProviderDescriptor(a.source, providers))),
    [checkedAlerts, providers],
  );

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
      case "source": return { label: "SOURCE", className: cn("cursor-pointer whitespace-nowrap", compactSplit ? "w-[74px] px-1.5" : "w-[84px] px-2") };
      case "severity": return { label: "SEV", className: cn("cursor-pointer whitespace-nowrap", compactSplit ? "w-[96px] px-1.5" : "w-[112px] px-2") };
      case "tenant": return { label: "TENANT / SITE", className: cn("cursor-pointer whitespace-nowrap", compactSplit ? "w-[128px] px-1.5" : "w-36 px-2") };
      case "rule": return { label: "FINDING / RULE", className: cn("cursor-pointer", compactSplit ? "px-1.5" : "min-w-[220px] px-2") };
      case "notes": return { label: ultraTight ? "AI" : "AI VERDICT & DRAFT", className: cn(ultraTight ? "w-[82px] px-1.5 whitespace-nowrap" : compactSplit ? "w-[32%] px-1.5" : "min-w-[250px] px-2") };
      case "assignee": return { label: "OWNER", className: "cursor-pointer w-24 whitespace-nowrap px-2" };
      case "time": return { label: "AGE / TIME", className: cn("cursor-pointer whitespace-nowrap", compactSplit ? "w-[118px] px-1.5" : "w-[144px] px-2") };
      case "id": return { label: "EVENT ID", className: "w-32 whitespace-nowrap px-2" };
      case "status": return { label: "STATUS", className: "cursor-pointer w-32 whitespace-nowrap px-2" };
      case "entities": return { label: "ENTITIES", className: "min-w-[160px] px-2" };
      case "verdict": return { label: "DISPOSITION", className: "cursor-pointer w-36 whitespace-nowrap px-2" };
    }
  }

  const cellCtx = {
    cellPad, rowPadding, density, allowTwoLineWrap, ultraTight, timezone,
    triagingAlertIds, siteByAlertId, clusterByAlertId, currentAnalystId, openClusterId, setOpenClusterId,
    onSelectAlert, onAssignToSelf, onOpenCloseoutDialog, onQuickStartInProgress, onQuickReopen,
  };

  return (
    <div
      ref={scrollBind.ref} onScroll={scrollBind.onScroll} data-testid="queue-table"
      role="region" aria-labelledby={captionId} tabIndex={0}
      className={cn(
        "sl-scroll-thin sl-contain-pane relative min-h-0 min-w-[320px] flex-1 overflow-auto bg-transparent px-3 pb-3 [outline-offset:-2px] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring",
        checkedAlerts.length >= 2 && "pb-16",
      )}
    >
      <div role="status" aria-live="polite" style={{ clipPath: "inset(50%)" }} className="sr-only">{sortAnnouncement}</div>
      <div className="sl-table-surface overflow-hidden bg-transparent">
        <Table style={{ borderCollapse: "separate", borderSpacing: 0 }} className={cn("w-full", compactSplit ? "table-fixed" : "table-auto")}>
          <caption id={captionId} className="sr-only">Security Alert Queue ({items.length} of {totalItemCount} alerts)</caption>
          <TableHeader className="sticky top-0 z-10 bg-elev-sheet">
            <TableRow>
              <TableHead scope="col" className={cn("px-2", hasSubgroups ? "w-16" : hasGroups ? "w-11" : "w-8")}>
                <Checkbox aria-label="Select all visible alerts" checked={allVisibleChecked} indeterminate={checkedAlerts.length > 0 && !allVisibleChecked} onChange={onToggleAllVisible} />
              </TableHead>
              {effectiveOrderedCols.map((colKey) => {
                const meta = headerMeta(colKey);
                const sortTarget = SORTABLE_COL[colKey];
                const isDropTarget = dragOverCol === colKey && dragCol !== colKey;
                const ariaSort = sortTarget && sortKey === sortTarget ? (sortDir === "asc" ? "ascending" : "descending") : undefined;
                return (
                  <TableHead
                    key={colKey} scope="col" aria-sort={ariaSort} data-col-key={colKey}
                    draggable={Boolean(onReorderColumn)} title={onReorderColumn ? "Drag to reorder column" : undefined}
                    onDragStart={(e) => { if (!onReorderColumn) return; setDragCol(colKey); e.dataTransfer?.setData("text/plain", colKey); if (e.dataTransfer) e.dataTransfer.effectAllowed = "move"; }}
                    onDragOver={(e) => { if (!onReorderColumn) return; e.preventDefault(); if (dragOverCol !== colKey) setDragOverCol(colKey); }}
                    onDragLeave={() => { if (dragOverCol === colKey) setDragOverCol(null); }}
                    onDrop={(e) => {
                      if (!onReorderColumn) return; e.preventDefault();
                      const from = (dragCol || e.dataTransfer?.getData("text/plain")) as QueueColKey;
                      setDragCol(null); setDragOverCol(null);
                      if (from && from !== colKey) onReorderColumn(from, colKey);
                    }}
                    onDragEnd={() => { setDragCol(null); setDragOverCol(null); }}
                    className={cn("group", meta.className, onReorderColumn && "select-none", dragCol === colKey && "opacity-60", isDropTarget && "border-l-2 border-l-cyan-bright bg-accent-active/40")}
                  >
                    {sortTarget ? (
                      <button
                        type="button" aria-description="Sortable" onClick={() => onSort(sortTarget)}
                        className="inline-flex w-full items-center justify-start gap-1 rounded text-left [outline-offset:-2px] hover:text-bright focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                      >
                        {onReorderColumn && <GripVertical className="h-3 w-3 shrink-0 opacity-0 transition-opacity group-hover:opacity-60 group-focus-visible:opacity-60" aria-hidden="true" />}
                        <span>{meta.label}</span>
                        <span aria-hidden="true">{sortArrow(sortTarget)}</span>
                      </button>
                    ) : (
                      <span className="inline-flex items-center gap-1">
                        {onReorderColumn && <GripVertical className="h-3 w-3 shrink-0 opacity-0 transition-opacity group-hover:opacity-60 group-focus-visible:opacity-60" aria-hidden="true" />}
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
                      {totalItemCount === 0 ? "No alerts in queue yet. Sync live connectors or configure sources in Settings." : "No queue findings match the active source and filter criteria."}
                    </div>
                    <div className="flex items-center justify-center gap-2">
                      {totalItemCount > 0 && onResetFilters ? (
                        <Button type="button" size="xs" variant="default" onClick={onResetFilters}>Reset Filters</Button>
                      ) : (
                        <>
                          <Button type="button" size="xs" variant="cyan" disabled={syncing} onClick={onRefreshQueue}>{syncing ? "Syncing..." : "Sync Live Connectors"}</Button>
                          <Button type="button" size="xs" variant="ghost" onClick={() => onOpenView("settings")}>Settings</Button>
                        </>
                      )}
                    </div>
                  </div>
                </TableCell>
              </TableRow>
            ) : (
              <>
                {paddingTop > 0 && <tr aria-hidden="true"><td colSpan={effectiveOrderedCols.length + 1} style={{ height: paddingTop, padding: 0, border: 0 }} /></tr>}
                {virtualItems.map((vi) => {
                  const row = rows[vi.index];
                  if (!row) return null;
                  if (row.kind === "group") {
                    const { group, collapsed, depth } = row;
                    const prefix = depth === 1 ? "queue-table-subgroup" : "queue-table-group";
                    return (
                      <QueueTableGroupRow
                        key={`${depth === 1 ? "sub" : "grp"}-${group.key}`} group={group} collapsed={collapsed}
                        depth={depth} testIdPrefix={prefix}
                        colSpan={effectiveOrderedCols.length + 1} rowRef={measureElement(vi.index)}
                        checkedIds={checkedIds} providers={providers}
                        onToggleCollapse={() => toggleGroup(group.key)}
                        onSelectGroupAlerts={onSelectGroupAlerts}
                        onStartGroupAlerts={onStartGroupAlerts}
                        onCloseGroupAlerts={onCloseGroupAlerts}
                        onReviewGroupFps={onReviewGroupFps} onCorrelateGroup={onCorrelateGroup}
                      />
                    );
                  }
                  const { alert: item, depth } = row;
                  const active = selectedAlert?.id === item.id;
                  const checked = checkedIds.has(item.id);
                  const prov = resolveProviderDescriptor(item.source, providers);
                  return (
                    <TableRow
                      key={item.id} ref={measureElement(vi.index)} tabIndex={0} data-testid={`queue-row-${item.id}`} data-alert-depth={depth} data-state={active ? "selected" : undefined}
                      className={cn(
                        "group cursor-pointer border-b border-border-hairline transition-colors [outline-offset:-2px] hover:bg-hover focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring",
                        depth === 2 && !active && "bg-surface/20",
                        depth === 1 && !active && "bg-surface/10",
                        active && "bg-accent-active hover:bg-accent-active",
                      )}
                      onClick={() => onSelectAlert(item)}
                      onContextMenu={(e) => {
                        if (!onRowContextMenu) return;
                        e.preventDefault();
                        onRowContextMenu(item, e.clientX, e.clientY);
                      }}
                      onKeyDown={(e) => { if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); onSelectAlert(item); } }}
                    >
                      <TableCell
                        className={cn(
                          rowPadding,
                          "relative",
                          depth === 2 ? "pl-11 pr-2" : depth === 1 ? "pl-6 pr-2" : "px-2",
                        )}
                        onClick={(e) => e.stopPropagation()}
                      >
                        {depth >= 1 && (
                          <span aria-hidden="true" className="pointer-events-none absolute inset-y-0 left-[16px] w-px bg-border/60" />
                        )}
                        {depth === 2 && (
                          <span aria-hidden="true" className="pointer-events-none absolute inset-y-0 left-[34px] w-px bg-border/60" />
                        )}
                        <Checkbox aria-label={`Select ${item.external_id}`} checked={checked} onChange={() => onToggleChecked(item.id)} />
                      </TableCell>
                      {effectiveOrderedCols.map((colKey) => renderQueueTableCell(colKey, item, prov, cellCtx))}
                    </TableRow>
                  );
                })}
                {paddingBottom > 0 && <tr aria-hidden="true"><td colSpan={effectiveOrderedCols.length + 1} style={{ height: paddingBottom, padding: 0, border: 0 }} /></tr>}
              </>
            )}
          </TableBody>
        </Table>
      </div>

      {checkedAlerts.length >= 2 && (
        <div className="pointer-events-none sticky bottom-3 z-30 flex justify-center">
          <div data-testid="queue-bulk-bar" className="pointer-events-auto flex w-fit flex-wrap items-center gap-2 rounded-full border border-border-strong bg-popover/95 px-3.5 py-1.5 shadow-2xl backdrop-blur">
            <Badge variant="default" className="font-mono text-[0.65625rem]">{checkedAlerts.length} selected</Badge>
            {onBulkMarkInProgress && startableChecked.length > 0 && (
              <Button
                type="button"
                size="xs"
                variant="secondary"
                data-testid="bulk-mark-in-progress-btn"
                disabled={startingBulk}
                onClick={() => {
                  setStartingBulk(true);
                  setBulkAssignError(null);
                  void onBulkMarkInProgress(startableChecked)
                    .catch((err) => setBulkAssignError(err instanceof Error ? err.message : String(err)))
                    .finally(() => setStartingBulk(false));
                }}
              >
                {startingBulk ? <Loader2 className="h-3 w-3 animate-spin" /> : <Play className="h-3 w-3 text-cyan-bright" />}
                {startingBulk ? "Updating..." : "Mark In-progress"}
              </Button>
            )}
            <Button type="button" size="xs" variant="cyan" disabled={!tenantCheck.ok} onClick={onCorrelateSelected}>
              <GitMerge className="h-3 w-3" />AI Correlate in Copilot
            </Button>
            <Button type="button" size="xs" variant="ok" disabled={!tenantCheck.ok} onClick={onOpenBulkCloseout}>
              <Sparkles className="h-3 w-3" />Bulk Approve AI Closeouts
            </Button>
            <Button
              type="button" size="xs" variant="secondary" disabled={assigningBulk}
              onClick={() => {
                setAssigningBulk(true); setBulkAssignError(null);
                void onBulkAssignToSelf().catch((err) => setBulkAssignError(err instanceof Error ? err.message : String(err))).finally(() => setAssigningBulk(false));
              }}
            >
              {assigningBulk ? <Loader2 className="h-3 w-3 animate-spin" /> : <UserCheck className="h-3 w-3" />}
              {assigningBulk ? "Assigning..." : "Assign to Me"}
            </Button>
            <Button type="button" size="xs" variant="ghost" onClick={onClearChecked}><X className="h-3 w-3" />Clear</Button>
            {!tenantCheck.ok && (
              <span data-testid="bulk-multitenant-warning" role="alert" className="inline-flex items-center gap-1 text-[0.65625rem] font-medium text-warn-bright">
                <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
                Multi-tenant selection: select 1 tenant to bulk close or correlate
              </span>
            )}
            {bulkAssignError && <span role="alert" className="text-[0.65625rem] text-destructive-bright">{bulkAssignError}</span>}
          </div>
        </div>
      )}
    </div>
  );
}
