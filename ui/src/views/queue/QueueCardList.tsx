import { useMemo, useRef, useState } from "react";
import {
  CheckSquare,
  ChevronDown,
  ChevronRight,
  GitMerge,
  Link2,
  Loader2,
  Play,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  UserCheck,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Checkbox } from "../../components/ui/checkbox";
import { useVirtualList } from "../../components/ui/VirtualList";
import { resolveProviderDescriptor, resolveStatusDisplayLabel } from "../../lib/alertProviders";
import {
  canQuickReopenInProgress,
  canQuickStartInProgress,
  isAlertClosedByWorkflow,
} from "../../lib/esWorkflow/workflow";
import { resolveAlertInstanceLabel } from "../../lib/integrationFields";
import {
  formatAgeTimeDisplay,
  formatOwnerDisplay,
} from "../../lib/queueFormatters";
import { getHydratedAlertTitle, getRawAlertTitleTemplate } from "../../lib/queueHydrate";
import { cn } from "../../lib/utils";
import type { AlertQueueItem, ProviderDescriptor, QueueDensity } from "../../types";
import { verdictPillInfo } from "./QueueTableCells";

export interface QueueCardClusterInfo {
  clusterId: string;
  label: string;
  reason?: string;
  relatedAlerts: AlertQueueItem[];
}

export interface QueueCardGroup {
  key: string;
  label: string;
  reasonBadge?: string;
  items: AlertQueueItem[];
  singleTenant: boolean;
  fpReadyIds: string[];
  verdictSummary?: string;
  worstSeverity?: string;
  isTenantContainer?: boolean;
  subgroups?: QueueCardGroup[];
}

export interface QueueCardListProps {
  items: AlertQueueItem[];
  groups?: QueueCardGroup[];
  collapsedGroups?: ReadonlySet<string>;
  onToggleGroupCollapsed?: (key: string) => void;
  selectedAlert: AlertQueueItem | null;
  checkedIds: Set<string>;
  providers: ProviderDescriptor[];
  density?: QueueDensity;
  timezone?: string | null;
  currentAnalystId?: string;
  triagingAlertIds?: ReadonlySet<string>;
  resolvedSitesById?: ReadonlyMap<string, string>;
  clustersByAlertId?: ReadonlyMap<string, QueueCardClusterInfo>;
  onSelectAlert: (alert: AlertQueueItem) => void;
  onToggleChecked: (alertId: string) => void;
  onAssignToSelf?: (alert: AlertQueueItem) => void | Promise<void>;
  onOpenCloseout: (alert: AlertQueueItem) => void;
  onQuickStartInProgress?: (alert: AlertQueueItem) => void | Promise<unknown>;
  onQuickReopen?: (alert: AlertQueueItem) => void | Promise<unknown>;
  onSelectGroupAlerts?: (alertIds: string[]) => void;
  onStartGroupAlerts?: (alertIds: string[]) => void | Promise<void>;
  onCloseGroupAlerts?: (alertIds: string[]) => void;
  onReviewGroupFps?: (alertIds: string[]) => void;
  onCorrelateGroup?: (alertIds: string[]) => void;
  onRowContextMenu?: (alert: AlertQueueItem, x: number, y: number) => void;
}

type VirtualCardRow =
  | { kind: "group"; group: QueueCardGroup; collapsed: boolean; depth: 0 | 1 }
  | { kind: "card"; alert: AlertQueueItem; depth: 0 | 1 | 2 };

function severityAccentBar(sev: string): string {
  const s = sev.toLowerCase();
  if (s === "critical" || s === "p1") return "bg-destructive-bright";
  if (s === "high" || s === "p2") return "bg-sev-high-bright";
  if (s === "medium" || s === "moderate" || s === "p3") return "bg-primary";
  return "bg-muted-foreground/50";
}

function severityBadgeVariant(sev: string): "destructive" | "sevHigh" | "default" | "meta" {
  const s = sev.toLowerCase();
  if (s === "critical" || s === "p1") return "destructive";
  if (s === "high" || s === "p2") return "sevHigh";
  if (s === "medium" || s === "moderate" || s === "p3") return "default";
  return "meta";
}

export function QueueCardList({
  items,
  groups,
  collapsedGroups: controlledCollapsed,
  onToggleGroupCollapsed,
  selectedAlert,
  checkedIds,
  providers,
  density = "comfortable",
  timezone,
  currentAnalystId = "",
  triagingAlertIds,
  resolvedSitesById,
  clustersByAlertId,
  onSelectAlert,
  onToggleChecked,
  onAssignToSelf,
  onOpenCloseout,
  onQuickStartInProgress,
  onQuickReopen,
  onSelectGroupAlerts,
  onStartGroupAlerts,
  onCloseGroupAlerts,
  onReviewGroupFps,
  onCorrelateGroup,
  onRowContextMenu,
}: QueueCardListProps) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const [localCollapsed, setLocalCollapsed] = useState<Set<string>>(() => new Set());
  const [hoveredClusterAlertId, setHoveredClusterAlertId] = useState<string | null>(null);
  const collapsedGroups = controlledCollapsed ?? localCollapsed;

  const collapseResetKey = useMemo(
    () =>
      JSON.stringify([
        groups?.map((g) => [g.key, g.subgroups?.length ?? 0]) ?? [],
        Array.from(collapsedGroups).sort(),
      ]),
    [groups, collapsedGroups],
  );

  const rows = useMemo<VirtualCardRow[]>(() => {
    if (groups && groups.length > 0) {
      const out: VirtualCardRow[] = [];
      for (const group of groups) {
        const collapsed = collapsedGroups.has(group.key);
        out.push({ kind: "group", group, collapsed, depth: 0 });
        if (collapsed) continue;
        if (group.subgroups && group.subgroups.length > 0) {
          for (const sub of group.subgroups) {
            const subCollapsed = collapsedGroups.has(sub.key);
            out.push({ kind: "group", group: sub, collapsed: subCollapsed, depth: 1 });
            if (!subCollapsed) {
              for (const alert of sub.items) out.push({ kind: "card", alert, depth: 2 });
            }
          }
        } else {
          for (const alert of group.items) {
            out.push({ kind: "card", alert, depth: 1 });
          }
        }
      }
      return out;
    }
    return items.map((alert) => ({ kind: "card", alert, depth: 0 }));
  }, [groups, items, collapsedGroups]);

  const cardEstimate = density === "compact" ? 78 : density === "spacious" ? 104 : 90;

  const virtualizer = useVirtualList({
    count: rows.length,
    estimateSize: (idx) => (rows[idx]?.kind === "group" ? 40 : cardEstimate),
    overscan: 6,
    scrollElementRef: scrollRef,
    gap: 4,
    resetKey: collapseResetKey,
  });

  function toggleGroupCollapsed(key: string) {
    if (onToggleGroupCollapsed) {
      onToggleGroupCollapsed(key);
      return;
    }
    setLocalCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  if (rows.length === 0) {
    return (
      <div
        data-testid="queue-card-list-empty"
        className="flex flex-1 flex-col items-center justify-center p-6 text-center text-xs text-dim"
      >
        No alerts match the current filters.
      </div>
    );
  }

  return (
    <div
      ref={scrollRef}
      data-testid="queue-card-list"
      role="region"
      aria-label="Alert triage cards"
      tabIndex={0}
      className="sl-scroll-thin min-h-0 flex-1 overflow-y-auto p-2 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
    >
      <div style={{ paddingTop: virtualizer.paddingTop, paddingBottom: virtualizer.paddingBottom }}>
        {virtualizer.virtualItems.map((vItem) => {
          const row = rows[vItem.index];
          if (!row) return null;

          if (row.kind === "group") {
            const { group, collapsed, depth } = row;
            const groupIds = group.items.map((a) => a.id);
            const allSelected = groupIds.length > 0 && groupIds.every((id) => checkedIds.has(id));
            const startableIds = group.items
              .filter((a) => canQuickStartInProgress(a, resolveProviderDescriptor(a.source, providers)))
              .map((a) => a.id);
            const fpCount = group.fpReadyIds.length;

            return (
              <div
                key={`${depth === 1 ? "subgroup" : "group"}-${group.key}`}
                ref={virtualizer.measureElement(vItem.index)}
                data-testid={`${depth === 1 ? "queue-card-subgroup" : "queue-card-group"}-${group.key}`}
                data-group-depth={depth}
                className={cn(
                  "mb-1 flex flex-wrap items-center gap-1.5 rounded-md border px-2 py-1.5 text-xs",
                  depth === 1 ? "ml-4 border-border/55 border-l-2 border-l-border-strong bg-surface/75" : "border-border/70 bg-bar/80",
                )}
              >
                <button
                  type="button"
                  aria-expanded={!collapsed}
                  onClick={() => toggleGroupCollapsed(group.key)}
                  className="flex min-w-0 flex-1 items-center gap-1.5 text-left font-semibold text-bright"
                >
                  {collapsed ? (
                    <ChevronRight className="h-3.5 w-3.5 shrink-0 text-dim" aria-hidden="true" />
                  ) : (
                    <ChevronDown className="h-3.5 w-3.5 shrink-0 text-dim" aria-hidden="true" />
                  )}
                  <span className="truncate">{group.label}</span>
                  <Badge variant="meta" className="h-4 px-1.5 font-mono text-[0.625rem]">
                    {group.items.length}
                  </Badge>
                  {group.worstSeverity && (
                    <Badge variant={severityBadgeVariant(group.worstSeverity)} className="h-4 px-1.5 text-[0.59375rem] capitalize">
                      {group.worstSeverity}
                    </Badge>
                  )}
                  {group.reasonBadge && (
                    <Badge variant="cyan" className="h-4 px-1.5 text-[0.59375rem]">
                      {group.reasonBadge}
                    </Badge>
                  )}
                  {group.verdictSummary && (
                    <span className="hidden truncate text-[0.65625rem] font-normal text-muted-foreground sm:inline">
                      {group.verdictSummary}
                    </span>
                  )}
                </button>

                <div className="flex shrink-0 flex-wrap items-center gap-1">
                  {onSelectGroupAlerts && (
                    <button
                      type="button"
                      aria-pressed={allSelected}
                      onClick={() => onSelectGroupAlerts(groupIds)}
                      className="rounded px-1.5 py-0.5 text-[0.625rem] font-medium text-muted-foreground hover:bg-hover hover:text-bright"
                      title={allSelected ? `Deselect all ${group.items.length} alerts in group` : `Select all ${group.items.length} alerts in group`}
                    >
                      {allSelected ? `Deselect (${group.items.length})` : `Select (${group.items.length})`}
                    </button>
                  )}
                  {startableIds.length > 0 && onStartGroupAlerts && (
                    <button
                      type="button"
                      data-testid={`group-start-${group.key}`}
                      onClick={() => void onStartGroupAlerts(startableIds)}
                      className="inline-flex items-center gap-1 rounded border border-cyan/40 bg-cyan-bg/35 px-1.5 py-0.5 text-[0.625rem] font-medium text-cyan-bright hover:brightness-110"
                      title="Move eligible alerts in group to In-progress"
                    >
                      <Play className="h-2.5 w-2.5" aria-hidden="true" />
                      Start ({startableIds.length})
                    </button>
                  )}
                  {group.singleTenant && onCloseGroupAlerts && (
                    <button
                      type="button"
                      data-testid={`group-close-${group.key}`}
                      onClick={() => onCloseGroupAlerts(groupIds)}
                      className="inline-flex items-center gap-1 rounded border border-border-strong bg-card px-1.5 py-0.5 text-[0.625rem] font-medium text-foreground hover:bg-hover hover:text-bright"
                      title="Close group alerts"
                    >
                      <ShieldCheck className="h-2.5 w-2.5 text-ok-bright" aria-hidden="true" />
                      Close Group…
                    </button>
                  )}
                  {group.singleTenant && fpCount > 0 && onReviewGroupFps && (
                    <button
                      type="button"
                      onClick={() => onReviewGroupFps(group.fpReadyIds)}
                      className="inline-flex items-center gap-1 rounded border border-ok/50 bg-ok-bg px-1.5 py-0.5 text-[0.625rem] font-semibold text-ok-bright hover:brightness-110"
                      title="Review and confirm closeout for high-confidence FP/Benign alerts"
                    >
                      <Sparkles className="h-2.5 w-2.5" aria-hidden="true" />
                      Review &amp; Close FPs ({fpCount})
                    </button>
                  )}
                  {group.singleTenant && group.items.length >= 2 && onCorrelateGroup && (
                    <button
                      type="button"
                      onClick={() => onCorrelateGroup(groupIds)}
                      className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[0.625rem] font-medium text-cyan-bright hover:bg-hover"
                      title="Correlate group alerts in AI Copilot"
                    >
                      <GitMerge className="h-2.5 w-2.5" aria-hidden="true" />
                      Correlate
                    </button>
                  )}
                </div>
              </div>
            );
          }

          const { alert, depth } = row;
          const isSelected = selectedAlert?.id === alert.id;
          const isChecked = checkedIds.has(alert.id);
          const isTriaging = triagingAlertIds?.has(alert.id) ?? false;
          const provider = resolveProviderDescriptor(alert.source, providers);
          const instanceLabel = resolveAlertInstanceLabel(alert);
          const hydratedTitle = getHydratedAlertTitle(alert);
          const rawTemplate = getRawAlertTitleTemplate(alert);
          const verdict = verdictPillInfo(alert, provider);
          const statusLabel = resolveStatusDisplayLabel(alert, provider);
          const isClosed = isAlertClosedByWorkflow(alert, provider);
          const canStart = Boolean(onQuickStartInProgress && canQuickStartInProgress(alert, provider));
          const canReopen = Boolean(onQuickReopen && isClosed && canQuickReopenInProgress(alert, provider));
          const ownerDisplay = formatOwnerDisplay(alert.assignee, alert.raw_json);
          const ageTime = formatAgeTimeDisplay(alert.occurred_at, timezone);
          const resolvedSite =
            resolvedSitesById?.get(alert.id) ??
            alert.evidence?.endpoint?.site_name ??
            alert.tenant_id;
          const cluster = clustersByAlertId?.get(alert.id);
          const relatedCount = cluster ? Math.max(0, cluster.relatedAlerts.length - 1) : 0;
          const canAssignToMe =
            Boolean(onAssignToSelf) &&
            Boolean(currentAnalystId) &&
            alert.assignee !== currentAnalystId;

          return (
            <div
              key={alert.id}
              ref={virtualizer.measureElement(vItem.index)}
              data-testid={`queue-card-${alert.id}`}
              data-alert-depth={depth}
              data-selected={isSelected ? "true" : undefined}
              className={cn(
                "sl-split-card group relative mb-0.5 flex cursor-pointer overflow-hidden transition-colors",
                depth === 2 ? "ml-8" : depth === 1 ? "ml-4" : "",
              )}
              onClick={() => onSelectAlert(alert)}
              onContextMenu={(e) => {
                if (!onRowContextMenu) return;
                e.preventDefault();
                onRowContextMenu(alert, e.clientX, e.clientY);
              }}
            >
              <div
                aria-hidden="true"
                className={cn("w-[3px] shrink-0", severityAccentBar(alert.severity))}
              />

              <div className="flex min-w-0 flex-1 flex-col gap-1 px-2.5 py-2">
                {/* Line 1: Checkbox + Source + Severity + Status + Age + Hover Actions */}
                <div className="flex items-center gap-1.5">
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="flex shrink-0 items-center"
                  >
                    <Checkbox
                      checked={isChecked}
                      aria-label={`Select alert ${hydratedTitle}`}
                      onChange={() => onToggleChecked(alert.id)}
                    />
                  </div>
                  <span className="rounded bg-bar px-1 py-0.5 font-mono text-[0.59375rem] font-semibold uppercase text-muted-foreground">
                    {provider?.short_badge ?? alert.source}
                  </span>
                  {instanceLabel && (
                    <span
                      data-testid={`card-instance-badge-${alert.id}`}
                      title={`Instance: ${instanceLabel}`}
                      className="max-w-[110px] truncate rounded bg-cyan-bg/35 px-1 py-0.5 font-mono text-[0.5625rem] font-medium text-cyan-bright"
                    >
                      {instanceLabel}
                    </span>
                  )}
                  <Badge
                    variant={severityBadgeVariant(alert.severity)}
                    className="h-4 px-1.5 text-[0.59375rem] uppercase"
                  >
                    {alert.severity}
                  </Badge>
                  <Badge
                    variant={isClosed ? "ok" : "meta"}
                    data-testid={`card-status-${alert.id}`}
                    className="h-4 max-w-[120px] truncate px-1.5 text-[0.59375rem]"
                    title={statusLabel}
                  >
                    {statusLabel}
                  </Badge>
                  <time
                    dateTime={ageTime.iso}
                    title={ageTime.fullTitle || alert.occurred_at}
                    className="ml-auto flex shrink-0 flex-col items-end font-mono leading-tight tabular-nums"
                  >
                    <span className="text-[0.625rem] font-medium text-bright">{ageTime.age}</span>
                    {ageTime.dateTime && (
                      <span className="text-[0.5625rem] text-dim">{ageTime.dateTime}</span>
                    )}
                  </time>

                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="flex items-center gap-0.5 opacity-0 transition-opacity focus-within:opacity-100 group-hover:opacity-100"
                  >
                    {canStart && (
                      <button
                        type="button"
                        data-testid={`card-start-in-progress-${alert.id}`}
                        aria-label={`Start In-progress ${hydratedTitle}`}
                        title="Start (In-progress)"
                        onClick={() => void onQuickStartInProgress?.(alert)}
                        className="inline-flex h-5 w-5 items-center justify-center rounded text-cyan-bright hover:bg-bar"
                      >
                        <Play className="h-3 w-3" aria-hidden="true" />
                      </button>
                    )}
                    {canReopen && (
                      <button
                        type="button"
                        data-testid={`card-reopen-${alert.id}`}
                        aria-label={`Reopen ${hydratedTitle}`}
                        title="Reopen (In-progress)"
                        onClick={() => void onQuickReopen?.(alert)}
                        className="inline-flex h-5 w-5 items-center justify-center rounded text-warn-bright hover:bg-bar"
                      >
                        <RotateCcw className="h-3 w-3" aria-hidden="true" />
                      </button>
                    )}
                    {canAssignToMe && (
                      <button
                        type="button"
                        aria-label={`Assign ${hydratedTitle} to me`}
                        title="Assign to me"
                        onClick={() => void onAssignToSelf?.(alert)}
                        className="inline-flex h-5 w-5 items-center justify-center rounded text-dim hover:bg-bar hover:text-bright"
                      >
                        <UserCheck className="h-3 w-3" aria-hidden="true" />
                      </button>
                    )}
                    <button
                      type="button"
                      aria-label={`Close out ${hydratedTitle}`}
                      title="Close Out... (opens review dialog)"
                      onClick={() => onOpenCloseout(alert)}
                      className="inline-flex h-5 w-5 items-center justify-center rounded text-dim hover:bg-bar hover:text-ok-bright"
                    >
                      <CheckSquare className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </div>
                </div>

                {/* Line 2: 2-line Hydrated Title */}
                <div
                  className="line-clamp-2 text-xs font-medium leading-snug text-bright"
                  title={rawTemplate ? `Raw template: ${rawTemplate}` : hydratedTitle}
                >
                  {hydratedTitle}
                </div>

                {/* Line 3: resolvedSite mono tag + AI/Disposition Verdict + Cluster pill + Owner */}
                <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                  {resolvedSite && (
                    <span className="max-w-[140px] truncate rounded bg-deep px-1.5 py-0.5 font-mono text-[0.625rem] text-muted-foreground">
                      {resolvedSite}
                    </span>
                  )}

                  {isTriaging ? (
                    <Badge variant="cyan" className="h-4 gap-1 px-1.5 text-[0.59375rem]">
                      <Loader2 className="h-2.5 w-2.5 animate-spin" aria-hidden="true" />
                      Triaging
                    </Badge>
                  ) : (
                    <Badge variant={verdict.variant} title={verdict.label} className="h-4 max-w-[140px] truncate px-1.5 text-[0.59375rem]">
                      {verdict.label}
                    </Badge>
                  )}

                  {relatedCount > 0 && cluster && (
                    <div
                      className="relative"
                      onMouseEnter={() => setHoveredClusterAlertId(alert.id)}
                      onMouseLeave={() =>
                        setHoveredClusterAlertId((cur) => (cur === alert.id ? null : cur))
                      }
                      onClick={(e) => e.stopPropagation()}
                    >
                      <button
                        type="button"
                        aria-expanded={hoveredClusterAlertId === alert.id}
                        onClick={() =>
                          setHoveredClusterAlertId((cur) =>
                            cur === alert.id ? null : alert.id,
                          )
                        }
                        className="inline-flex items-center gap-1 rounded border border-cyan/40 bg-cyan-bg px-1.5 py-0.5 text-[0.59375rem] font-medium text-cyan-bright hover:brightness-110"
                      >
                        <Link2 className="h-2.5 w-2.5" aria-hidden="true" />
                        {relatedCount} related
                      </button>

                      {hoveredClusterAlertId === alert.id && (
                        <div
                          role="tooltip"
                          className="absolute bottom-full left-0 z-40 mb-1 w-60 rounded-md border border-border bg-card p-2 text-[0.6875rem] shadow-lg"
                        >
                          <div className="mb-1 flex items-center gap-1 font-semibold text-bright">
                            <ShieldCheck className="h-3 w-3 text-cyan-bright" aria-hidden="true" />
                            <span className="truncate">{cluster.label}</span>
                          </div>
                          {cluster.reason && (
                            <div className="mb-1 text-[0.625rem] text-dim">{cluster.reason}</div>
                          )}
                          <ul className="space-y-0.5">
                            {cluster.relatedAlerts
                              .filter((rel) => rel.id !== alert.id)
                              .slice(0, 4)
                              .map((rel) => {
                                const relTitle = getHydratedAlertTitle(rel);
                                return (
                                  <li key={rel.id}>
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setHoveredClusterAlertId(null);
                                        onSelectAlert(rel);
                                      }}
                                      className="w-full truncate rounded px-1 py-0.5 text-left text-[0.625rem] text-foreground hover:bg-hover"
                                    >
                                      {relTitle}
                                    </button>
                                  </li>
                                );
                              })}
                          </ul>
                        </div>
                      )}
                    </div>
                  )}

                  {ownerDisplay !== "Unassigned" && (
                    <span className="ml-auto max-w-[110px] truncate text-[0.625rem] text-dim" title={alert.assignee || ownerDisplay}>
                      {ownerDisplay}
                    </span>
                  )}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
