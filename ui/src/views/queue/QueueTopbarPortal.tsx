import { Building2, Columns2, Grid3X3, Layers, Loader2, RefreshCw, Table2, X } from "lucide-react";
import { createPortal } from "react-dom";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import type { AlertCluster } from "../../lib/queueGrouping";
import { cn } from "../../lib/utils";
import type { QueueViewMode } from "../../types";

export interface QueueTopbarPortalProps {
  topbarSlot: HTMLElement | null;
  visibleCount: number;
  totalCount: number;
  triagingCount: number;
  viewMode: QueueViewMode;
  syncing: boolean;
  groupByTenant?: boolean;
  onToggleGroupByTenant?: () => void;
  onOpenAttackMatrix?: () => void;
  onChangeViewMode: (mode: QueueViewMode) => void;
  onRefreshQueue: () => void;
}

export function QueueTopbarPortal({
  topbarSlot,
  visibleCount,
  totalCount,
  triagingCount,
  viewMode,
  syncing,
  groupByTenant = true,
  onToggleGroupByTenant,
  onOpenAttackMatrix,
  onChangeViewMode,
  onRefreshQueue,
}: QueueTopbarPortalProps) {
  const countLabel = visibleCount === totalCount ? `${totalCount}` : `${visibleCount} / ${totalCount}`;

  const content = (
    <div
      data-testid="queue-topbar-controls"
      style={{ containerType: "inline-size" }}
      className="flex min-w-0 flex-1 items-center justify-between gap-2"
    >
      <div className="flex min-w-0 items-center gap-2">
        <span className="truncate text-xs font-semibold text-bright">Queue</span>
        <Badge data-testid="queue-visible-count" variant="meta" className="shrink-0 font-mono text-[0.625rem] tabular-nums">
          {countLabel}
        </Badge>
        {triagingCount > 0 && (
          <Badge data-testid="queue-triaging-count" variant="cyan" className="shrink-0 animate-pulse gap-1 font-mono text-[0.625rem]">
            <Loader2 className="h-2.5 w-2.5 animate-spin" aria-hidden="true" />
            <span>Triaging {triagingCount}</span>
          </Badge>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        {onToggleGroupByTenant && (
          <Button
            type="button"
            size="xs"
            variant={groupByTenant ? "secondary" : "ghost"}
            data-testid="queue-group-by-tenant-toggle"
            aria-pressed={groupByTenant}
            title="Nest IOC-first Auto-Clusters inside each tenant"
            onClick={onToggleGroupByTenant}
            className="h-6 gap-1 px-2 text-[0.6875rem]"
          >
            <Building2 className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span className="hidden @[640px]:inline">By Tenant</span>
          </Button>
        )}

        {onOpenAttackMatrix && (
          <Button
            type="button"
            size="xs"
            variant="ghost"
            data-testid="queue-attack-matrix-btn"
            aria-label="Open ATT&CK Matrix"
            title="Open MITRE ATT&CK Coverage Matrix"
            onClick={onOpenAttackMatrix}
            className="h-6 gap-1 px-2 text-[0.6875rem]"
          >
            <Grid3X3 className="h-3 w-3 shrink-0 text-cyan-bright" aria-hidden="true" />
            <span className="hidden @[560px]:inline">ATT&amp;CK Matrix</span>
          </Button>
        )}

        <div
          role="group"
          aria-label="Queue layout mode"
          className="inline-flex items-center rounded-md border border-border/80 bg-deep p-0.5"
        >
          <button
            type="button"
            data-testid="queue-view-mode-table"
            aria-pressed={viewMode === "table"}
            title="Table view (v)"
            onClick={() => onChangeViewMode("table")}
            className={cn(
              "inline-flex h-5 items-center gap-1 rounded px-2 text-[0.6875rem] font-medium transition-colors",
              viewMode === "table" ? "bg-accent-active text-bright" : "text-muted-foreground hover:text-bright",
            )}
          >
            <Table2 className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span className="hidden @[440px]:inline">Table</span>
          </button>
          <button
            type="button"
            data-testid="queue-view-mode-split"
            aria-pressed={viewMode === "split"}
            title="Split card rail view (v)"
            onClick={() => onChangeViewMode("split")}
            className={cn(
              "inline-flex h-5 items-center gap-1 rounded px-2 text-[0.6875rem] font-medium transition-colors",
              viewMode === "split" ? "bg-accent-active text-bright" : "text-muted-foreground hover:text-bright",
            )}
          >
            <Columns2 className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span className="hidden @[440px]:inline">Split</span>
          </button>
        </div>

        <Button
          type="button"
          size="xs"
          variant="ghost"
          data-testid="queue-refresh-btn"
          aria-label="Refresh Queue"
          disabled={syncing}
          title="Reload Queue alerts from configured connectors"
          onClick={onRefreshQueue}
          className="h-6 gap-1 px-2 text-[0.6875rem]"
        >
          <RefreshCw className={cn("h-3 w-3 shrink-0", syncing && "animate-spin")} aria-hidden="true" />
          <span className="hidden @[580px]:inline">{syncing ? "Syncing..." : "Refresh"}</span>
        </Button>
      </div>
    </div>
  );

  if (topbarSlot) {
    return createPortal(content, topbarSlot);
  }

  return (
    <div
      data-testid="queue-standalone-topbar"
      className="flex h-10 shrink-0 items-center border-b border-border bg-bar/80 px-3"
    >
      {content}
    </div>
  );
}

export function QueueClusterBanner({
  clusters,
  onGroupByClusters,
  onDismiss,
}: {
  clusters: AlertCluster[];
  onGroupByClusters: () => void;
  onDismiss: () => void;
}) {
  const totalAlerts = clusters.reduce((s, c) => s + c.alerts.length, 0);
  return (
    <div
      data-testid="queue-cluster-banner"
      className="flex shrink-0 items-center justify-between gap-2 border-b border-cyan/30 bg-cyan-bg/15 px-3 py-1 text-xs"
    >
      <div className="flex min-w-0 items-center gap-2 truncate text-foreground">
        <Layers className="h-3.5 w-3.5 shrink-0 text-cyan-bright" aria-hidden="true" />
        <span className="truncate">
          {clusters.length} related alert cluster{clusters.length === 1 ? "" : "s"} detected ({totalAlerts} alerts) ·{" "}
          {clusters.slice(0, 2).map((c) => `${c.label} (${c.alerts.length})`).join(", ")}
        </span>
      </div>
      <div className="flex shrink-0 items-center gap-1">
        <Button type="button" size="xs" variant="cyan" onClick={onGroupByClusters}>
          Group by Clusters
        </Button>
        <button
          type="button"
          aria-label="Dismiss cluster notice"
          onClick={onDismiss}
          className="rounded p-0.5 text-dim hover:bg-hover hover:text-bright"
        >
          <X className="h-3 w-3" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}
