import type { Dispatch, ReactNode, SetStateAction } from "react";
import {
  ChevronDown, ChevronRight, GitMerge, Link2, Loader2, Play, RotateCcw,
  ShieldCheck, Sparkles, UserCheck,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { TableCell, TableRow } from "../../components/ui/table";
import { resolveDispositionDisplayLabel, resolveProviderDescriptor, resolveStatusDisplayLabel } from "../../lib/alertProviders";
import {
  canQuickReopenInProgress,
  canQuickStartInProgress,
  findProviderDispositionOption,
  isAlertClosedByWorkflow,
  isDefaultDisposition,
} from "../../lib/esWorkflow/workflow";
import { resolveAlertInstanceLabel } from "../../lib/integrationFields";
import {
  formatCompactExternalId,
  formatHumanTimestamp,
  formatOwnerDisplay,
  formatRelativeTimestamp,
  toIsoTimestamp,
} from "../../lib/queueFormatters";
import type { AlertCluster, QueueAlertGroup } from "../../lib/queueGrouping";
import { getHydratedAlertDescription, getHydratedAlertTitle, getRawAlertTitleTemplate } from "../../lib/queueHydrate";
import { computeAlertSla, type QueueSlaConfig } from "../../lib/queueSla";
import { cn } from "../../lib/utils";
import type { AlertQueueItem, ProviderDescriptor, QueueColKey, QueueDensity } from "../../types";

export function severityVariant(sev: string): "destructive" | "sevHigh" | "default" | "meta" {
  const s = sev.toLowerCase();
  if (s === "critical" || s === "p1") return "destructive";
  if (s === "high" || s === "p2") return "sevHigh";
  if (s === "medium" || s === "moderate" || s === "p3") return "default";
  return "meta";
}

function dispositionToneToVariant(tone?: string): "destructive" | "ok" | "warn" | "benign" | "meta" {
  const t = (tone || "").toLowerCase();
  if (t === "danger") return "destructive";
  if (t === "ok") return "ok";
  if (t === "warn") return "warn";
  if (t === "benign") return "benign";
  return "meta";
}

export function verdictPillInfo(
  item: AlertQueueItem,
  prov?: ProviderDescriptor | null,
): {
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
  const disp = (item.disposition || "").trim();
  if (disp && !isDefaultDisposition(disp, prov)) {
    const opt = findProviderDispositionOption(disp, prov);
    const label = resolveDispositionDisplayLabel(item, prov);
    if (opt?.tone) {
      return { label, variant: dispositionToneToVariant(opt.tone) };
    }
    const low = disp.toLowerCase();
    if (low === "true_positive" || low === "threat" || low === "disposition:1") return { label, variant: "destructive" };
    if (low === "false_positive" || low === "clean" || low === "disposition:3" || low === "disposition:4") return { label, variant: "ok" };
    if (low === "benign_positive" || low === "spam" || low === "benign" || low === "disposition:2") return { label, variant: "benign" };
    return { label, variant: "warn" };
  }
  return { label: "Untriaged", variant: "meta" };
}

function formatVerdictBreakdown(group: QueueAlertGroup): string {
  if (group.verdictSummary) return group.verdictSummary;
  const parts: string[] = [];
  if (group.verdictCounts.tp > 0) parts.push(`${group.verdictCounts.tp} TP`);
  if (group.verdictCounts.fp > 0) parts.push(`${group.verdictCounts.fp} FP`);
  if (group.verdictCounts.benign > 0) parts.push(`${group.verdictCounts.benign} Benign`);
  if (group.verdictCounts.suspicious > 0) parts.push(`${group.verdictCounts.suspicious} Susp`);
  if (group.verdictCounts.other > 0) parts.push(`${group.verdictCounts.other} Other`);
  if (group.verdictCounts.untriaged > 0) parts.push(`${group.verdictCounts.untriaged} Untriaged`);
  return parts.join(" · ");
}

export interface RenderCellContext {
  cellPad: string;
  rowPadding: string;
  density: QueueDensity;
  allowTwoLineWrap: boolean;
  ultraTight: boolean;
  timezone?: string | null;
  slaConfig: QueueSlaConfig;
  slaHighlightMode: boolean;
  triagingAlertIds?: ReadonlySet<string>;
  siteByAlertId?: ReadonlyMap<string, string>;
  clusterByAlertId?: ReadonlyMap<string, AlertCluster>;
  currentAnalystId: string;
  openClusterId: string | null;
  setOpenClusterId: Dispatch<SetStateAction<string | null>>;
  onSelectAlert: (alert: AlertQueueItem) => void;
  onAssignToSelf?: (alert: AlertQueueItem) => void | Promise<void>;
  onOpenCloseoutDialog?: (alert: AlertQueueItem) => void;
  onQuickStartInProgress?: (alert: AlertQueueItem) => void | Promise<unknown>;
  onQuickReopen?: (alert: AlertQueueItem) => void | Promise<unknown>;
}

export function renderQueueTableCell(
  colKey: QueueColKey,
  item: AlertQueueItem,
  prov: ProviderDescriptor,
  ctx: RenderCellContext,
): ReactNode {
  const vp = verdictPillInfo(item, prov);
  const hydratedDesc = getHydratedAlertDescription(item);
  const draftPreview = (item.closeout_note || item.ai_triage?.executive_summary || hydratedDesc || "").replace(/\*\*/g, "");
  const { cellPad, rowPadding, density, allowTwoLineWrap, ultraTight, slaConfig, slaHighlightMode } = ctx;

  switch (colKey) {
    case "source": {
      const instanceLabel = resolveAlertInstanceLabel(item);
      return (
        <TableCell key="source" className={cellPad}>
          <div className="flex flex-col items-start gap-0.5">
            <Badge variant="meta" className="shrink-0 whitespace-nowrap font-mono text-[0.625rem]" title={prov.display_name}>{prov.short_badge}</Badge>
            {instanceLabel && (
              <span
                data-testid={`alert-instance-badge-${item.id}`}
                title={`Instance: ${instanceLabel}`}
                className="max-w-[92px] truncate rounded bg-cyan-bg/35 px-1 py-px font-mono text-[0.5625rem] font-medium text-cyan-bright"
              >
                {instanceLabel}
              </span>
            )}
          </div>
        </TableCell>
      );
    }
    case "severity": {
      const sla = slaConfig.enabled ? computeAlertSla(item, slaConfig, Date.now(), prov) : null;
      const isHighSev = ["critical", "p1", "high", "p2"].includes(item.severity.toLowerCase());
      const emphasizeSla = Boolean(sla && (isHighSev || slaHighlightMode));
      return (
        <TableCell key="severity" className={cellPad}>
          <div className="flex flex-col items-start gap-0.5">
            <Badge variant={severityVariant(item.severity)} className="shrink-0 whitespace-nowrap capitalize">{item.severity}</Badge>
            {sla && sla.status !== "closed" && (
              <span
                className={cn(
                  "inline-flex items-center gap-1 whitespace-nowrap font-mono text-[0.625rem] tabular-nums leading-tight",
                  emphasizeSla && sla.status === "breached" ? "font-semibold text-destructive-bright" : emphasizeSla && sla.status === "at_risk" ? "text-warn-bright" : "text-dim",
                )}
                title={`SLA ${sla.status.replace("_", " ")} (target ${sla.targetMins}m)`}
              >
                {emphasizeSla && sla.status === "breached" && <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-destructive-bright" aria-hidden="true" />}
                {emphasizeSla && sla.status === "at_risk" && <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-warn-bright" aria-hidden="true" />}
                <span>{sla.label}</span>
              </span>
            )}
          </div>
        </TableCell>
      );
    }
    case "tenant": {
      const resolvedSite = ctx.siteByAlertId?.get(item.id) || item.evidence?.endpoint?.site_name || item.tenant_id || "—";
      const showSubTenant = Boolean(item.tenant_id && resolvedSite.toLowerCase() !== item.tenant_id.toLowerCase());
      return (
        <TableCell key="tenant" className={cellPad}>
          <div className="truncate font-semibold text-bright" title={resolvedSite}>{resolvedSite}</div>
          {showSubTenant && <div className="truncate font-mono text-[10px] text-dim" title={item.tenant_id}>{item.tenant_id}</div>}
        </TableCell>
      );
    }
    case "rule": {
      const hydratedTitle = getHydratedAlertTitle(item);
      const rawTemplate = getRawAlertTitleTemplate(item);
      const compactId = formatCompactExternalId(item.external_id);
      const cluster = ctx.clusterByAlertId?.get(item.id);
      const relatedCount = cluster ? Math.max(0, cluster.alerts.length - 1) : 0;
      const clusterKey = cluster ? `${item.id}:${cluster.id}` : null;
      const canAssign = Boolean(ctx.onAssignToSelf && (!ctx.currentAnalystId || item.assignee !== ctx.currentAnalystId));
      const canStart = Boolean(ctx.onQuickStartInProgress && canQuickStartInProgress(item, prov));
      const canReopen = Boolean(ctx.onQuickReopen && isAlertClosedByWorkflow(item, prov) && canQuickReopenInProgress(item, prov));
      return (
        <TableCell key="rule" className={cellPad}>
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0 flex-1">
              <div
                className={cn("font-semibold leading-snug text-bright", allowTwoLineWrap ? "line-clamp-2 break-words" : "truncate")}
                title={rawTemplate ? `Raw template: ${rawTemplate}` : hydratedTitle}
              >
                {hydratedTitle}
              </div>
              <div className="mt-0.5 flex flex-wrap items-center gap-1.5">
                {item.external_id && (
                  <span className="truncate font-mono text-[10px] text-dim" title={item.external_id}>
                    {compactId}
                  </span>
                )}
                {cluster && relatedCount > 0 && clusterKey && (
                  <div
                    className="relative inline-flex"
                    onMouseEnter={() => ctx.setOpenClusterId(clusterKey)}
                    onMouseLeave={() => ctx.setOpenClusterId((prev) => (prev === clusterKey ? null : prev))}
                    onClick={(e) => e.stopPropagation()}
                  >
                    <button
                      type="button" data-testid={`cluster-badge-${item.id}`} aria-expanded={ctx.openClusterId === clusterKey}
                      onClick={() => ctx.setOpenClusterId((prev) => (prev === clusterKey ? null : clusterKey))}
                      className="inline-flex items-center gap-1 rounded bg-cyan-bg/35 px-1.5 py-0.5 font-mono text-[0.59375rem] font-semibold text-cyan-bright hover:bg-cyan-bg/60"
                    >
                      <Link2 className="h-2.5 w-2.5" aria-hidden="true" />
                      <span>{relatedCount} related</span>
                    </button>
                    {ctx.openClusterId === clusterKey && (
                      <div role="region" aria-label="Related clustered alerts" className="absolute left-0 top-full z-40 mt-1 w-64 rounded-md border border-border-strong bg-popover p-2 text-xs shadow-xl">
                        <div className="mb-1 text-[0.625rem] font-semibold uppercase tracking-wider text-cyan-bright">{cluster.reason}</div>
                        <div className="space-y-1">
                          {cluster.alerts.filter((p) => p.id !== item.id).slice(0, 4).map((peer) => {
                            const peerTitle = getHydratedAlertTitle(peer);
                            return (
                              <button key={peer.id} type="button" onClick={() => { ctx.setOpenClusterId(null); ctx.onSelectAlert(peer); }} className="flex w-full items-center justify-between gap-1.5 rounded px-1.5 py-1 text-left text-[0.6875rem] hover:bg-hover">
                                <span className="truncate font-medium text-bright" title={peerTitle}>{peerTitle}</span>
                                <span className="shrink-0 font-mono text-[0.59375rem] text-dim" title={peer.external_id}>{formatCompactExternalId(peer.external_id)}</span>
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
              {density === "spacious" && draftPreview && <div className="mt-0.5 line-clamp-2 text-[0.6875rem] text-muted-foreground">{draftPreview}</div>}
            </div>
            {(canStart || canReopen || canAssign || ctx.onOpenCloseoutDialog) && (
              <div className="flex shrink-0 items-center gap-1 opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100" onClick={(e) => e.stopPropagation()}>
                {canStart && ctx.onQuickStartInProgress && (
                  <button
                    type="button"
                    data-testid={`row-start-in-progress-${item.id}`}
                    title="Start (In-progress)"
                    aria-label={`Start In-progress ${item.external_id}`}
                    onClick={() => void ctx.onQuickStartInProgress?.(item)}
                    className="inline-flex h-6 items-center gap-1 rounded border border-cyan/40 bg-cyan-bg/35 px-1.5 text-[0.625rem] font-medium text-cyan-bright hover:bg-cyan-bg/65"
                  >
                    <Play className="h-3 w-3" aria-hidden="true" />
                  </button>
                )}
                {canReopen && ctx.onQuickReopen && (
                  <button
                    type="button"
                    data-testid={`row-reopen-${item.id}`}
                    title="Reopen (In-progress)"
                    aria-label={`Reopen ${item.external_id}`}
                    onClick={() => void ctx.onQuickReopen?.(item)}
                    className="inline-flex h-6 items-center gap-1 rounded border border-warn/40 bg-warn-bg/35 px-1.5 text-[0.625rem] font-medium text-warn-bright hover:bg-warn-bg/65"
                  >
                    <RotateCcw className="h-3 w-3" aria-hidden="true" />
                  </button>
                )}
                {canAssign && ctx.onAssignToSelf && (
                  <button type="button" title="Assign to me" aria-label={`Assign ${item.external_id} to me`} onClick={() => void ctx.onAssignToSelf?.(item)} className="inline-flex h-6 items-center gap-1 rounded border border-border/80 bg-card px-1.5 text-[0.625rem] font-medium text-foreground hover:bg-hover hover:text-bright">
                    <UserCheck className="h-3 w-3" aria-hidden="true" />
                  </button>
                )}
                {ctx.onOpenCloseoutDialog && (
                  <button type="button" title="Close Out..." aria-label={`Close Out ${item.external_id}`} onClick={() => ctx.onOpenCloseoutDialog?.(item)} className="inline-flex h-6 items-center gap-1 rounded border border-ok/40 bg-ok-bg/40 px-1.5 text-[0.625rem] font-medium text-ok-bright hover:bg-ok-bg/70">
                    <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                  </button>
                )}
              </div>
            )}
          </div>
        </TableCell>
      );
    }
    case "notes": {
      const isRowTriaging = Boolean(ctx.triagingAlertIds?.has(item.id));
      return (
        <TableCell key="notes" className={cellPad}>
          <div className={cn("flex min-w-0 gap-1.5", allowTwoLineWrap ? "items-start" : "items-center")}>
            {isRowTriaging ? (
              <Badge variant="cyan" data-testid={`row-triaging-${item.id}`} className="mt-0.5 shrink-0 animate-pulse whitespace-nowrap font-mono text-[0.59375rem]">
                <Loader2 className="mr-1 h-2.5 w-2.5 animate-spin" />Triaging...
              </Badge>
            ) : (
              <Badge variant={vp.variant} title={vp.label} className="mt-0.5 max-w-[140px] shrink-0 truncate whitespace-nowrap font-mono text-[0.59375rem]">{vp.label}</Badge>
            )}
            {!ultraTight && draftPreview && (
              <span title={draftPreview} className={cn("min-w-0 text-[0.6875rem] leading-snug text-muted-foreground", allowTwoLineWrap ? "line-clamp-2 break-words" : "truncate")}>{draftPreview}</span>
            )}
          </div>
        </TableCell>
      );
    }
    case "assignee": {
      const ownerDisplay = formatOwnerDisplay(item.assignee, item.raw_json);
      return (
        <TableCell key="assignee" className={cn(cellPad, "whitespace-nowrap text-[0.6875rem]")}>
          {ownerDisplay !== "Unassigned" ? (
            <span className="truncate font-medium text-foreground" title={item.assignee || ownerDisplay}>{ownerDisplay}</span>
          ) : (
            <span data-testid="unassigned-pill" className="text-[0.6875rem] italic text-dim">unassigned</span>
          )}
        </TableCell>
      );
    }
    case "time": {
      const iso = toIsoTimestamp(item.occurred_at) ?? undefined;
      const human = formatHumanTimestamp(item.occurred_at, ctx.timezone);
      return (
        <TableCell key="time" className={cn(cellPad, "whitespace-nowrap font-mono text-[0.6875rem] text-dim")} title={human || item.occurred_at}>
          <time dateTime={iso}>{formatRelativeTimestamp(item.occurred_at)}</time>
        </TableCell>
      );
    }
    case "id":
      return (
        <TableCell key="id" className={cn(rowPadding, "font-mono text-[0.6875rem]")} title={item.external_id}>
          {formatCompactExternalId(item.external_id)}
        </TableCell>
      );
    case "status":
      return <TableCell key="status" className={cn(rowPadding, "max-w-[180px] truncate text-[0.6875rem]")} title={resolveStatusDisplayLabel(item, prov)}>{resolveStatusDisplayLabel(item, prov)}</TableCell>;
    case "entities":
      return (
        <TableCell key="entities" className={rowPadding}>
          <div className="flex flex-wrap gap-1">{item.entities.slice(0, 2).map((e) => <Badge key={e} variant="meta" className="font-mono text-[0.59375rem]">{e}</Badge>)}</div>
        </TableCell>
      );
    case "verdict":
      return <TableCell key="verdict" className={cn(rowPadding, "max-w-[200px] truncate text-[0.6875rem]")} title={resolveDispositionDisplayLabel(item, prov)}>{resolveDispositionDisplayLabel(item, prov)}</TableCell>;
  }
}

export function QueueTableGroupRow({
  group, collapsed, colSpan, rowRef, checkedIds, providers,
  onToggleCollapse, onSelectGroupAlerts, onStartGroupAlerts, onCloseGroupAlerts,
  onReviewGroupFps, onCorrelateGroup,
}: {
  group: QueueAlertGroup;
  collapsed: boolean;
  colSpan: number;
  rowRef: (el: HTMLTableRowElement | null) => void;
  checkedIds: ReadonlySet<string>;
  providers: ProviderDescriptor[];
  onToggleCollapse: () => void;
  onSelectGroupAlerts?: (ids: string[]) => void;
  onStartGroupAlerts?: (ids: string[]) => void | Promise<void>;
  onCloseGroupAlerts?: (ids: string[]) => void;
  onReviewGroupFps?: (ids: string[]) => void;
  onCorrelateGroup?: (ids: string[]) => void;
}) {
  const groupIds = group.alerts.map((a) => a.id);
  const allSelected = groupIds.length > 0 && groupIds.every((id) => checkedIds.has(id));
  const startableIds = group.alerts
    .filter((a) => canQuickStartInProgress(a, resolveProviderDescriptor(a.source, providers)))
    .map((a) => a.id);
  const verdictSummary = formatVerdictBreakdown(group);
  return (
    <TableRow ref={rowRef} data-testid={`queue-table-group-${group.key}`} className="bg-bar/70 hover:bg-bar/90">
      <TableCell colSpan={colSpan} className="px-2.5 py-1.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <button type="button" aria-expanded={!collapsed} onClick={onToggleCollapse} className="flex min-w-0 items-center gap-1.5 text-left text-xs font-semibold text-bright">
            {collapsed ? <ChevronRight className="h-3.5 w-3.5 shrink-0 text-dim" aria-hidden="true" /> : <ChevronDown className="h-3.5 w-3.5 shrink-0 text-dim" aria-hidden="true" />}
            <span className="truncate">{group.label}</span>
            {group.sublabel && <span className="truncate text-[0.6875rem] font-normal text-dim">{group.sublabel}</span>}
            <Badge variant="meta" className="h-4 px-1.5 font-mono text-[0.625rem]">{group.count}</Badge>
            <Badge variant={severityVariant(group.worstSeverity)} className="h-4 px-1.5 text-[0.59375rem] capitalize">{group.worstSeverity}</Badge>
            {verdictSummary && <span className="hidden text-[0.6875rem] font-normal text-muted-foreground sm:inline">{verdictSummary}</span>}
          </button>
          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
            {onSelectGroupAlerts && (
              <Button type="button" size="xs" variant="ghost" aria-pressed={allSelected} onClick={() => onSelectGroupAlerts(groupIds)}>
                {allSelected ? `Deselect (${group.count})` : `Select (${group.count})`}
              </Button>
            )}
            {startableIds.length > 0 && onStartGroupAlerts && (
              <Button
                type="button"
                size="xs"
                variant="secondary"
                data-testid={`group-start-${group.key}`}
                onClick={() => void onStartGroupAlerts(startableIds)}
              >
                <Play className="h-3 w-3 text-cyan-bright" />Start ({startableIds.length})
              </Button>
            )}
            {group.singleTenant.ok && onCloseGroupAlerts && (
              <Button
                type="button"
                size="xs"
                variant="outline"
                data-testid={`group-close-${group.key}`}
                onClick={() => onCloseGroupAlerts(groupIds)}
              >
                <ShieldCheck className="h-3 w-3 text-ok-bright" />Close Group…
              </Button>
            )}
            {group.singleTenant.ok && group.fpReviewCount > 0 && onReviewGroupFps && (
              <Button type="button" size="xs" variant="ok" onClick={() => onReviewGroupFps(group.fpReviewAlertIds)}>
                <Sparkles className="h-3 w-3" />Review &amp; Close FPs ({group.fpReviewCount})
              </Button>
            )}
            {group.singleTenant.ok && group.canCorrelate && onCorrelateGroup && (
              <Button type="button" size="xs" variant="cyan" onClick={() => onCorrelateGroup(groupIds)}>
                <GitMerge className="h-3 w-3" />Correlate
              </Button>
            )}
          </div>
        </div>
      </TableCell>
    </TableRow>
  );
}
