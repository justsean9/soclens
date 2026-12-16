import { useMemo, useRef, useState } from "react";
import {
  CheckSquare,
  ChevronDown,
  ChevronRight,
  GitMerge,
  Link2,
  Loader2,
  ShieldCheck,
  Sparkles,
  UserCheck,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Checkbox } from "../../components/ui/checkbox";
import { useVirtualList } from "../../components/ui/VirtualList";
import { resolveProviderDescriptor } from "../../lib/alertProviders";
import { resolveAlertInstanceLabel } from "../../lib/integrationFields";
import { cn } from "../../lib/utils";
import type { AlertQueueItem, ProviderDescriptor, QueueDensity } from "../../types";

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
}

export interface QueueCardListProps {
  items: AlertQueueItem[];
  groups?: QueueCardGroup[];
  selectedAlert: AlertQueueItem | null;
  checkedIds: Set<string>;
  providers: ProviderDescriptor[];
  density?: QueueDensity;
  currentAnalystId?: string;
  triagingAlertIds?: ReadonlySet<string>;
  resolvedSitesById?: ReadonlyMap<string, string>;
  clustersByAlertId?: ReadonlyMap<string, QueueCardClusterInfo>;
  onSelectAlert: (alert: AlertQueueItem) => void;
  onToggleChecked: (alertId: string) => void;
  onAssignToSelf?: (alert: AlertQueueItem) => void | Promise<void>;
  onOpenCloseout: (alert: AlertQueueItem) => void;
  onSelectGroupAlerts?: (alertIds: string[]) => void;
  onReviewGroupFps?: (alertIds: string[]) => void;
  onCorrelateGroup?: (alertIds: string[]) => void;
  onRowContextMenu?: (alert: AlertQueueItem, x: number, y: number) => void;
}

type VirtualCardRow =
  | { kind: "group"; group: QueueCardGroup; collapsed: boolean }
  | { kind: "card"; alert: AlertQueueItem };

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

function verdictPill(item: AlertQueueItem): {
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
  if (disp === "true_positive" || disp === "threat") return { label: "TP", variant: "destructive" };
  if (disp === "false_positive" || disp === "clean") return { label: "FP", variant: "ok" };
  if (disp === "benign_positive" || disp === "spam" || disp === "benign") {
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

export function QueueCardList({
  items,
  groups,
  selectedAlert,
  checkedIds,
  providers,
  density = "comfortable",
  currentAnalystId = "",
  triagingAlertIds,
  resolvedSitesById,
  clustersByAlertId,
  onSelectAlert,
  onToggleChecked,
  onAssignToSelf,
  onOpenCloseout,
  onSelectGroupAlerts,
  onReviewGroupFps,
  onCorrelateGroup,
  onRowContextMenu,
}: QueueCardListProps) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const [collapsedGroups, setCollapsedGroups] = useState<Set<string>>(() => new Set());
  const [hoveredClusterAlertId, setHoveredClusterAlertId] = useState<string | null>(null);

  const rows = useMemo<VirtualCardRow[]>(() => {
    if (groups && groups.length > 0) {
      const out: VirtualCardRow[] = [];
      for (const group of groups) {
        const collapsed = collapsedGroups.has(group.key);
        out.push({ kind: "group", group, collapsed });
        if (!collapsed) {
          for (const alert of group.items) {
            out.push({ kind: "card", alert });
          }
        }
      }
      return out;
    }
    return items.map((alert) => ({ kind: "card", alert }));
  }, [groups, items, collapsedGroups]);

  const cardEstimate = density === "compact" ? 78 : density === "spacious" ? 104 : 90;

  const virtualizer = useVirtualList({
    count: rows.length,
    estimateSize: (idx) => (rows[idx]?.kind === "group" ? 40 : cardEstimate),
    overscan: 6,
    scrollElementRef: scrollRef,
    gap: 4,
  });

  function toggleGroupCollapsed(key: string) {
    setCollapsedGroups((prev) => {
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
            const { group, collapsed } = row;
            const groupIds = group.items.map((a) => a.id);
            const fpCount = group.fpReadyIds.length;

            return (
              <div
                key={`group-${group.key}`}
                ref={virtualizer.measureElement(vItem.index)}
                data-testid={`queue-card-group-${group.key}`}
                className="mb-1 flex flex-wrap items-center gap-1.5 rounded-md border border-border/70 bg-bar/80 px-2 py-1.5 text-xs"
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
                  {group.reasonBadge && (
                    <Badge variant="cyan" className="h-4 px-1.5 text-[0.59375rem]">
                      {group.reasonBadge}
                    </Badge>
                  )}
                </button>

                <div className="flex shrink-0 items-center gap-1">
                  {onSelectGroupAlerts && (
                    <button
                      type="button"
                      onClick={() => onSelectGroupAlerts(groupIds)}
                      className="rounded px-1.5 py-0.5 text-[0.625rem] font-medium text-muted-foreground hover:bg-hover hover:text-bright"
                      title={`Select all ${group.items.length} alerts in group`}
                    >
                      Select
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

          const { alert } = row;
          const isSelected = selectedAlert?.id === alert.id;
          const isChecked = checkedIds.has(alert.id);
          const isTriaging = triagingAlertIds?.has(alert.id) ?? false;
          const provider = resolveProviderDescriptor(alert.source, providers);
          const instanceLabel = resolveAlertInstanceLabel(alert);
          const verdict = verdictPill(alert);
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
              className={cn(
                "group relative mb-1 flex cursor-pointer overflow-hidden rounded-md border transition-colors",
                isSelected
                  ? "border-accent-brand/80 bg-accent-active/70"
                  : "border-border/70 bg-card/60 hover:border-border hover:bg-hover/50",
              )}
              onClick={() => onSelectAlert(alert)}
              onContextMenu={(e) => {
                if (!onRowContextMenu) return;
                e.preventDefault();
                onRowContextMenu(alert, e.clientX, e.clientY);
              }}
            >
              {/* 3px left severity accent bar */}
              <div
                aria-hidden="true"
                className={cn("w-[3px] shrink-0", severityAccentBar(alert.severity))}
              />

              <div className="flex min-w-0 flex-1 flex-col gap-1 px-2.5 py-2">
                {/* Line 1: Checkbox + Source + Severity + Age + Hover Actions */}
                <div className="flex items-center gap-1.5">
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="flex shrink-0 items-center"
                  >
                    <Checkbox
                      checked={isChecked}
                      aria-label={`Select alert ${alert.title}`}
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
                  <span className="ml-auto font-mono text-[0.625rem] text-dim tabular-nums">
                    {formatAgeCompact(alert.occurred_at)}
                  </span>

                  {/* Safe hover quick-actions (never auto-close) */}
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="flex items-center gap-0.5 opacity-0 transition-opacity focus-within:opacity-100 group-hover:opacity-100"
                  >
                    {canAssignToMe && (
                      <button
                        type="button"
                        aria-label={`Assign ${alert.title} to me`}
                        title="Assign to me"
                        onClick={() => void onAssignToSelf?.(alert)}
                        className="inline-flex h-5 w-5 items-center justify-center rounded text-dim hover:bg-bar hover:text-bright"
                      >
                        <UserCheck className="h-3 w-3" aria-hidden="true" />
                      </button>
                    )}
                    <button
                      type="button"
                      aria-label={`Close out ${alert.title}`}
                      title="Close Out... (opens review dialog)"
                      onClick={() => onOpenCloseout(alert)}
                      className="inline-flex h-5 w-5 items-center justify-center rounded text-dim hover:bg-bar hover:text-ok-bright"
                    >
                      <CheckSquare className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </div>
                </div>

                {/* Line 2: 2-line Title */}
                <div className="line-clamp-2 text-xs font-medium leading-snug text-bright">
                  {alert.title}
                </div>

                {/* Line 3: resolvedSite mono tag + AI Verdict + Cluster pill + Owner */}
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
                    <Badge variant={verdict.variant} className="h-4 px-1.5 text-[0.59375rem]">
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
                              .map((rel) => (
                                <li key={rel.id}>
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setHoveredClusterAlertId(null);
                                      onSelectAlert(rel);
                                    }}
                                    className="w-full truncate rounded px-1 py-0.5 text-left text-[0.625rem] text-foreground hover:bg-hover"
                                  >
                                    {rel.title}
                                  </button>
                                </li>
                              ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  )}

                  {alert.assignee && (
                    <span className="ml-auto max-w-[90px] truncate text-[0.625rem] text-dim">
                      {alert.assignee}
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
